//! What a locked worker says about its lock, and the one rule that reads it.
//!
//! Everything here is plain data and compiled on every system: the worker fills the facts of its
//! own system in, they travel in its `Ready`, and the main process applies [`walls`] to them. Facts
//! are a worker's word and nothing more; [`Worker::inspect`](crate::Worker::inspect) asks the
//! system itself.

/// The lowest Landlock ABI that counts as a wall on its own: ABI 4 is the first that restricts
/// TCP as well as the file system (Linux 6.7).
pub const MIN_LANDLOCK_ABI: u32 = 4;

/// What [`lock`](crate::lock) established, one variant per system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockFacts {
    /// Landlock, seccomp and namespaces.
    Linux(LinuxFacts),
    /// A container, a restricted token, a job and mitigation policies.
    Windows(WindowsFacts),
    /// A Seatbelt profile.
    Macos(MacosFacts),
}

/// The facts of a worker on Linux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxFacts {
    /// The Landlock ABI enforced, `None` without Landlock.
    pub landlock_abi: Option<u32>,
    /// The seccomp filter is installed.
    pub seccomp: bool,
    /// What the namespaces achieved.
    pub namespaces: NamespaceFacts,
    /// The first namespace step that failed, if one did.
    pub namespace_failure: Option<NamespaceFailure>,
}

/// The facts of a worker on Windows (docs/PORT.md 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsFacts {
    /// The process runs in an AppContainer.
    pub container: bool,
    /// How many capabilities its container has; none is what it must have.
    pub capabilities: u16,
    /// Its token is restricted, and the better one it started with was given up.
    pub restricted: bool,
    /// It is in a job with the limits it must have.
    pub job: bool,
    /// The mitigation policies in force: the bits `MITIGATION_*`.
    pub mitigations: u32,
    /// What was tried and refused as it must be: the bits `TRIED_*`; and
    /// [`SAID_LESS_PRIVILEGED`](Self::SAID_LESS_PRIVILEGED).
    pub tried: u8,
}

impl WindowsFacts {
    /// No call into the window part of the kernel.
    pub const MITIGATION_NO_WIN32K: u32 = 1;
    /// No new executable memory.
    pub const MITIGATION_NO_DYNAMIC_CODE: u32 = 1 << 1;
    /// No child process.
    pub const MITIGATION_NO_CHILD_PROCESS: u32 = 1 << 2;
    /// Only libraries that Microsoft signed.
    pub const MITIGATION_SIGNED_LIBRARIES: u32 = 1 << 3;
    /// No extension points.
    pub const MITIGATION_NO_EXTENSION_POINTS: u32 = 1 << 4;
    /// The mitigations without which nothing counts as locked. If measurement W1 says that one of
    /// them stops the worker, it leaves this set and docs/PORT.md 3.2 says why.
    pub const MITIGATIONS: u32 = Self::MITIGATION_NO_WIN32K
        | Self::MITIGATION_NO_DYNAMIC_CODE
        | Self::MITIGATION_NO_CHILD_PROCESS
        | Self::MITIGATION_SIGNED_LIBRARIES
        | Self::MITIGATION_NO_EXTENSION_POINTS;

    /// A file of the system could no longer be opened after the start token was given up.
    pub const TRIED_SYSTEM_FILE: u8 = 1;
    /// Executable memory was refused.
    pub const TRIED_DYNAMIC_CODE: u8 = 1 << 1;
    /// Everything that is tried at every start.
    pub const TRIED: u8 = Self::TRIED_SYSTEM_FILE | Self::TRIED_DYNAMIC_CODE;
    /// The system said that the container is a less privileged one. If this is missing, the worker
    /// could not find out: this Windows does not know the question (a "no" is an error of
    /// [`lock`](crate::lock)). No wall rests on it, so [`walls`] does not ask for it; it is here so
    /// that it can be logged and seen.
    pub const SAID_LESS_PRIVILEGED: u8 = 1 << 2;
}

/// The facts of a worker on macOS (docs/PORT.md 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacosFacts {
    /// The system took the profile.
    pub profile: bool,
    /// What was tried and refused as it must be: the bits `TRIED_*`.
    pub tried: u8,
}

impl MacosFacts {
    /// `/etc/passwd`, readable a moment before, could no longer be opened.
    pub const TRIED_SYSTEM_FILE: u8 = 1;
    /// The user's home could no longer be opened. Not set where there is nothing to try: the
    /// session was given the home itself (or a folder around it), or the user's home is not in
    /// `/Users`. So [`walls`] does not ask for it; a home that *could* be opened is an error of
    /// [`lock`](crate::lock), not a missing bit.
    pub const TRIED_HOME: u8 = 1 << 1;
    /// A connection to this computer was refused by the lock, not by the closed port.
    pub const TRIED_CONNECTION: u8 = 1 << 2;
    /// No program could be started.
    pub const TRIED_PROGRAM: u8 = 1 << 3;
}

/// How strongly a confined process is isolated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// The file system and the network are both walled off, on top of seccomp and hygiene: the
    /// file system by Landlock (any ABI) or by an empty root with the folders bound into it, the
    /// network by Landlock ABI 4 or by an empty network namespace.
    Full,
    /// Seccomp and hygiene only: the policy accepted it on a kernel with neither wall. The
    /// process cannot open sockets or start programs, but the file system is not walled off when
    /// the policy allows a folder (with no folder, seccomp refuses every `open`).
    Reduced,
}

/// One step of the namespace set-up that failed, by the kernel's error number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceFailure {
    /// What was being done.
    pub step: &'static str,
    /// The `errno` the kernel returned.
    pub errno: i32,
}

/// What the namespace wall achieved, as far as the isolation rule is concerned. Which step
/// failed and why is in [`LinuxFacts::namespace_failure`]; the rule does not depend on it, so these
/// facts are plain values a worker can report to the main process over IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NamespaceFacts {
    /// The policy uses no namespaces.
    NotUsed,
    /// They could not all be entered: no wall.
    NotEntered,
    /// Entered (an empty network namespace walls off the network), but the root could not be
    /// emptied or a folder could not be bound into it: the file system is not walled off.
    NetworkOnly,
    /// Entered, with an empty root holding every allowed folder: both walls.
    Full,
}

/// The two walls a worker needs, and which of them stand. Linux's rule: the file
/// system is walled off by Landlock (any ABI) or by the namespaces' empty root, and the network
/// by Landlock ABI 4 or by the empty network namespace. [`walls`] says it for every system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Walls {
    /// The file system is walled off.
    pub file_system: bool,
    /// The network is walled off.
    pub network: bool,
}

impl Walls {
    /// The walls that stand, given the Landlock ABI enforced (`None` without Landlock) and what
    /// the namespaces achieved.
    pub fn from_facts(landlock_abi: Option<u32>, namespaces: NamespaceFacts) -> Self {
        let landlock = landlock_abi.unwrap_or(0);
        Self {
            file_system: landlock >= 1 || namespaces == NamespaceFacts::Full,
            network: landlock >= crate::MIN_LANDLOCK_ABI
                || matches!(
                    namespaces,
                    NamespaceFacts::NetworkOnly | NamespaceFacts::Full
                ),
        }
    }

    /// [`Isolation::Full`] with both walls, [`Isolation::Reduced`] otherwise (which only a
    /// policy that accepts reduced isolation runs with).
    pub fn isolation(self) -> Isolation {
        if self.file_system && self.network {
            Isolation::Full
        } else {
            Isolation::Reduced
        }
    }
}

/// Every step a [`NamespaceFailure`] can name, in a fixed order: a worker reports a failed step
/// to the main process by its index here (the worker crate's `namespace_step`; both are one
/// build). A test beside Linux's steps fails when one is not in this list or an entry is unused.
pub const NAMESPACE_STEPS: [&str; 33] = [
    "finding the worker program",
    "creating the map writer's socket",
    "starting the map writer",
    "the map writer did not answer",
    "the map writer entering a new user namespace",
    "writing setgroups",
    "writing the user ID map",
    "writing the group ID map",
    "opening the new user namespace",
    "collecting the map writer",
    "checking the new user namespace",
    "joining the new user namespace",
    "checking the ID maps",
    "entering the other namespaces",
    "sethostname",
    "making mounts private",
    "finding a folder's path",
    "cloning a folder's mount",
    "checking a folder's identity",
    "restricting a folder's mount",
    "mounting the new root",
    "making a folder's mount point",
    "binding a folder",
    "entering the new root",
    "pivot_root",
    "detaching the old root",
    "making the new root read-only",
    "opening a bound folder",
    "replacing a folder's descriptor",
    "cloning a resolver file's mount",
    "making a resolver file's mount point",
    "binding a resolver file",
    "restricting a resolver file's mount",
];

/// Which walls stand, going by what a worker said. The same rule for every system: a wall counts
/// only if its parts are all there, and nothing counts if the parts that hold the lock itself
/// together are missing.
///
/// | | File system | Network | Without this, neither |
/// | --- | --- | --- | --- |
/// | Linux | Landlock, or the empty root | Landlock ABI 4, or the empty network namespace | seccomp |
/// | Windows | container and restricted token | container without capabilities | job, mitigations, the tries |
/// | macOS | the profile, a system file tried | the profile, a connection tried | starting a program tried |
///
/// Only Linux may run with a wall missing, and only if the user allowed it (docs/PORT.md D11); on
/// the others the main process must end a worker whose facts lack one, which
/// [`Isolation::Reduced`] alone does not say.
pub fn walls(facts: &LockFacts) -> Walls {
    const NONE: Walls = Walls {
        file_system: false,
        network: false,
    };
    let has = |bits: u32, wanted: u32| bits & wanted == wanted;
    match facts {
        LockFacts::Linux(facts) => {
            if facts.seccomp {
                Walls::from_facts(facts.landlock_abi, facts.namespaces)
            } else {
                NONE
            }
        }
        LockFacts::Windows(facts) => {
            let whole = facts.job
                && has(facts.mitigations, WindowsFacts::MITIGATIONS)
                && has(facts.tried.into(), WindowsFacts::TRIED.into());
            if whole {
                Walls {
                    file_system: facts.container && facts.restricted,
                    network: facts.container && facts.capabilities == 0,
                }
            } else {
                NONE
            }
        }
        LockFacts::Macos(facts) => {
            if facts.profile && has(facts.tried.into(), MacosFacts::TRIED_PROGRAM.into()) {
                Walls {
                    file_system: has(facts.tried.into(), MacosFacts::TRIED_SYSTEM_FILE.into()),
                    network: has(facts.tried.into(), MacosFacts::TRIED_CONNECTION.into()),
                }
            } else {
                NONE
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const LINUX: LinuxFacts = LinuxFacts {
        landlock_abi: Some(6),
        seccomp: true,
        namespaces: NamespaceFacts::Full,
        namespace_failure: None,
    };
    const WINDOWS: WindowsFacts = WindowsFacts {
        container: true,
        capabilities: 0,
        restricted: true,
        job: true,
        mitigations: WindowsFacts::MITIGATIONS,
        tried: WindowsFacts::TRIED,
    };
    const MACOS: MacosFacts = MacosFacts {
        profile: true,
        tried: MacosFacts::TRIED_SYSTEM_FILE
            | MacosFacts::TRIED_CONNECTION
            | MacosFacts::TRIED_PROGRAM,
    };

    fn pair(facts: &LockFacts) -> (bool, bool) {
        let walls = walls(facts);
        (walls.file_system, walls.network)
    }

    #[test]
    fn a_whole_lock_has_both_walls() {
        for facts in [
            LockFacts::Linux(LINUX),
            LockFacts::Windows(WINDOWS),
            LockFacts::Macos(MACOS),
        ] {
            assert_eq!(pair(&facts), (true, true), "{facts:?}");
            assert_eq!(walls(&facts).isolation(), Isolation::Full);
        }
    }

    #[test]
    fn linux_without_seccomp_has_no_wall() {
        let facts = LinuxFacts {
            seccomp: false,
            ..LINUX
        };
        assert_eq!(pair(&LockFacts::Linux(facts)), (false, false));
    }

    #[test]
    fn linux_follows_its_own_rule() {
        let facts = LinuxFacts {
            landlock_abi: Some(3),
            namespaces: NamespaceFacts::NotEntered,
            ..LINUX
        };
        assert_eq!(pair(&LockFacts::Linux(facts)), (true, false));
    }

    #[test]
    fn each_part_of_the_windows_lock_counts() {
        let cases = [
            (
                WindowsFacts {
                    container: false,
                    ..WINDOWS
                },
                (false, false),
            ),
            (
                WindowsFacts {
                    capabilities: 1,
                    ..WINDOWS
                },
                (true, false),
            ),
            (
                WindowsFacts {
                    restricted: false,
                    ..WINDOWS
                },
                (false, true),
            ),
            (
                WindowsFacts {
                    job: false,
                    ..WINDOWS
                },
                (false, false),
            ),
        ];
        for (facts, expected) in cases {
            assert_eq!(pair(&LockFacts::Windows(facts)), expected, "{facts:?}");
        }
        for bit in 0..5 {
            let facts = WindowsFacts {
                mitigations: WindowsFacts::MITIGATIONS & !(1 << bit),
                ..WINDOWS
            };
            assert_eq!(pair(&LockFacts::Windows(facts)), (false, false), "{bit}");
        }
        // Of an older Windows, which does not know the question.
        assert_eq!(WindowsFacts::TRIED & WindowsFacts::SAID_LESS_PRIVILEGED, 0);
        for bit in 0..2 {
            let facts = WindowsFacts {
                tried: WindowsFacts::TRIED & !(1 << bit),
                ..WINDOWS
            };
            assert_eq!(pair(&LockFacts::Windows(facts)), (false, false), "{bit}");
        }
    }

    #[test]
    fn each_part_of_the_macos_lock_counts() {
        let without = |bit: u8| {
            pair(&LockFacts::Macos(MacosFacts {
                tried: MACOS.tried & !bit,
                ..MACOS
            }))
        };
        assert_eq!(without(MacosFacts::TRIED_SYSTEM_FILE), (false, true));
        assert_eq!(without(MacosFacts::TRIED_CONNECTION), (true, false));
        assert_eq!(without(MacosFacts::TRIED_PROGRAM), (false, false));
        // There may be no home to try.
        assert_eq!(without(MacosFacts::TRIED_HOME), (true, true));
        let no_profile = MacosFacts {
            profile: false,
            ..MACOS
        };
        assert_eq!(pair(&LockFacts::Macos(no_profile)), (false, false));
    }

    proptest! {
        /// Whatever a worker claims, taking a part away never adds a wall.
        #[test]
        fn fewer_facts_never_make_more_walls(
            profile: bool,
            tried: u8,
            fewer: u8,
            job: bool,
            mitigations: u32,
        ) {
            let more = walls(&LockFacts::Macos(MacosFacts { profile, tried }));
            let less = walls(&LockFacts::Macos(MacosFacts { profile, tried: tried & fewer }));
            prop_assert!(more.file_system || !less.file_system);
            prop_assert!(more.network || !less.network);
            let windows = |tried, mitigations| {
                walls(&LockFacts::Windows(WindowsFacts { job, mitigations, tried, ..WINDOWS }))
            };
            let more = windows(tried, mitigations);
            let less = windows(tried & fewer, mitigations & u32::from(fewer));
            prop_assert!(more.file_system || !less.file_system);
            prop_assert!(more.network || !less.network);
        }
    }
}
