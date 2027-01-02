//! A session's isolation, worked out from the facts its worker reported before it read anything
//! from a server.
//!
//! The rule is the sandbox's own, [`asya_connect_sandbox::walls`], applied to the facts the worker
//! reported (ARCHITECTURE 2.2, docs/PORT.md 3.2 and 5.1): a worker is fully isolated when two walls
//! stand, one around the **file system** and one around the **network**, on top of what holds the lock
//! together.
//!
//! On Linux a wall can be missing where the kernel offers less. Isolation is reduced then, and such a
//! session starts only if the user allowed it; its header says which wall is missing and why. A
//! report without seccomp is never accepted. Windows and macOS have no reduced lock: a report there
//! that lacks anything is not one of a worker that locked itself in (docs/PORT.md D11).

use std::fmt;

use asya_connect_ipc::{LandlockStatus, NamespaceStatus, SandboxReport};
use asya_connect_sandbox::{
    LinuxFacts, LockFacts, MIN_LANDLOCK_ABI, MacosFacts, NamespaceFacts, NamespaceFailure, Walls,
    WindowsFacts, walls,
};
use asya_connect_worker::namespace_step;

/// How strongly a session is isolated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationLevel {
    /// Both walls stand.
    Full,
    /// A wall is missing; allowed by the user.
    Reduced,
}

/// A wall a session's worker runs without, with the facts that say why. Only on Linux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationGap {
    /// The worker can reach the file system: no Landlock, and no empty root.
    NoFileSystemWall {
        /// Landlock's state.
        landlock: LandlockStatus,
        /// The namespaces' state.
        namespaces: NamespaceStatus,
    },
    /// The worker can reach the network: Landlock older than ABI 4 (or none), and no network
    /// namespace of its own.
    NoNetworkWall {
        /// Landlock's state.
        landlock: LandlockStatus,
        /// The namespaces' state.
        namespaces: NamespaceStatus,
    },
}

fn landlock_text(landlock: LandlockStatus) -> String {
    match landlock {
        LandlockStatus::NotEnforced => "the kernel has no Landlock".to_owned(),
        LandlockStatus::Enforced { abi } => format!("Landlock is at ABI {abi}"),
    }
}

fn namespaces_text(namespaces: NamespaceStatus) -> String {
    match namespaces {
        NamespaceStatus::NotUsed => "namespaces are not used".to_owned(),
        NamespaceStatus::NotEntered { step, errno } => format!(
            "user namespaces are not available ({} failed with error {errno})",
            namespace_step::name(step)
        ),
        NamespaceStatus::NetworkOnly { step, errno } => format!(
            "the empty root could not be made ({} failed with error {errno})",
            namespace_step::name(step)
        ),
        NamespaceStatus::Full => "the namespaces are complete".to_owned(),
    }
}

impl fmt::Display for IsolationGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoFileSystemWall {
                landlock,
                namespaces,
            } => write!(
                f,
                "the file system is not walled off: {}, and {}",
                landlock_text(*landlock),
                namespaces_text(*namespaces)
            ),
            Self::NoNetworkWall {
                landlock,
                namespaces,
            } => write!(
                f,
                "the network is not walled off: {} (ABI {MIN_LANDLOCK_ABI} is needed), and {}",
                landlock_text(*landlock),
                namespaces_text(*namespaces)
            ),
        }
    }
}

/// A session's isolation, read from its worker's report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Isolation {
    report: SandboxReport,
    walls: Walls,
}

/// The sandbox's facts in a worker's report.
fn facts(report: &SandboxReport) -> LockFacts {
    match *report {
        SandboxReport::Linux {
            landlock,
            seccomp,
            namespaces,
        } => {
            let failed = |step, errno| {
                Some(NamespaceFailure {
                    step: namespace_step::name(step),
                    errno,
                })
            };
            let (namespaces, namespace_failure) = match namespaces {
                NamespaceStatus::NotUsed => (NamespaceFacts::NotUsed, None),
                NamespaceStatus::NotEntered { step, errno } => {
                    (NamespaceFacts::NotEntered, failed(step, errno))
                }
                NamespaceStatus::NetworkOnly { step, errno } => {
                    (NamespaceFacts::NetworkOnly, failed(step, errno))
                }
                NamespaceStatus::Full => (NamespaceFacts::Full, None),
            };
            LockFacts::Linux(LinuxFacts {
                landlock_abi: match landlock {
                    LandlockStatus::Enforced { abi } => Some(u32::from(abi)),
                    LandlockStatus::NotEnforced => None,
                },
                seccomp,
                namespaces,
                namespace_failure,
            })
        }
        SandboxReport::Windows {
            container,
            capabilities,
            restricted,
            job,
            mitigations,
            tried,
        } => LockFacts::Windows(WindowsFacts {
            container,
            capabilities,
            restricted,
            job,
            mitigations,
            tried,
        }),
        SandboxReport::Macos { profile, tried } => LockFacts::Macos(MacosFacts { profile, tried }),
    }
}

impl Isolation {
    /// Works the walls out from a worker's report; `None` if it is not one of a worker that locked
    /// itself in: without seccomp on Linux, without any part of the lock elsewhere.
    pub(crate) fn from_report(report: &SandboxReport) -> Option<Self> {
        let walls = walls(&facts(report));
        let locked = match report {
            SandboxReport::Linux { seccomp, .. } => *seccomp,
            SandboxReport::Windows { .. } | SandboxReport::Macos { .. } => {
                walls.file_system && walls.network
            }
        };
        locked.then_some(Self {
            report: *report,
            walls,
        })
    }

    /// Full or reduced.
    pub fn level(&self) -> IsolationLevel {
        if self.walls.file_system && self.walls.network {
            IsolationLevel::Full
        } else {
            IsolationLevel::Reduced
        }
    }

    /// What the worker reported.
    pub fn report(&self) -> &SandboxReport {
        &self.report
    }

    /// What the worker reported, as the sandbox's own facts: for who words them, without the protocol.
    pub fn facts(&self) -> LockFacts {
        facts(&self.report)
    }

    /// The walls that are missing, each with its reason; empty when isolation is full.
    pub fn gaps(&self) -> Vec<IsolationGap> {
        let SandboxReport::Linux {
            landlock,
            namespaces,
            ..
        } = self.report
        else {
            return Vec::new();
        };
        let mut gaps = Vec::new();
        if !self.walls.file_system {
            gaps.push(IsolationGap::NoFileSystemWall {
                landlock,
                namespaces,
            });
        }
        if !self.walls.network {
            gaps.push(IsolationGap::NoNetworkWall {
                landlock,
                namespaces,
            });
        }
        gaps
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    /// What a worker reports where user namespaces are not available: its map writer could not
    /// enter one (EPERM). The step's code comes from the shared table, so a new step cannot
    /// make this test describe another failure.
    fn no_userns() -> NamespaceStatus {
        NamespaceStatus::NotEntered {
            step: namespace_step::code("the map writer entering a new user namespace"),
            errno: 1,
        }
    }
    const NO_ROOT: NamespaceStatus = NamespaceStatus::NetworkOnly { step: 18, errno: 1 };

    fn isolation(
        landlock: Option<u8>,
        seccomp: bool,
        namespaces: NamespaceStatus,
    ) -> Option<Isolation> {
        Isolation::from_report(&SandboxReport::Linux {
            landlock: landlock.map_or(LandlockStatus::NotEnforced, |abi| {
                LandlockStatus::Enforced { abi }
            }),
            seccomp,
            namespaces,
        })
    }

    fn level_and_gaps(isolation: Option<Isolation>) -> Option<(IsolationLevel, usize, usize)> {
        isolation.map(|i| {
            let gaps = i.gaps();
            let fs = gaps
                .iter()
                .filter(|g| matches!(g, IsolationGap::NoFileSystemWall { .. }))
                .count();
            (i.level(), fs, gaps.len() - fs)
        })
    }

    #[test]
    fn the_walls_follow_the_sandbox_rule() {
        use IsolationLevel::{Full, Reduced};
        let cases = [
            // (landlock, namespaces) → (level, file-system gaps, network gaps)
            (Some(6), NamespaceStatus::Full, (Full, 0, 0)),
            (Some(4), NamespaceStatus::NotUsed, (Full, 0, 0)),
            (Some(4), no_userns(), (Full, 0, 0)),
            (None, NamespaceStatus::Full, (Full, 0, 0)),
            // Landlock 1 to 3 walls off files; namespaces entered wall off the network.
            (Some(3), NO_ROOT, (Full, 0, 0)),
            (Some(3), NamespaceStatus::Full, (Full, 0, 0)),
            (Some(3), no_userns(), (Reduced, 0, 1)),
            (None, NO_ROOT, (Reduced, 1, 0)),
            (None, no_userns(), (Reduced, 1, 1)),
            (None, NamespaceStatus::NotUsed, (Reduced, 1, 1)),
        ];
        for (landlock, namespaces, expected) in cases {
            assert_eq!(
                level_and_gaps(isolation(landlock, true, namespaces)),
                Some(expected),
                "{landlock:?} {namespaces:?}"
            );
        }
    }

    #[test]
    fn a_report_without_seccomp_is_refused() {
        assert_eq!(isolation(Some(6), false, NamespaceStatus::Full), None);
    }

    #[test]
    fn gaps_say_which_wall_and_why() {
        let gaps = isolation(None, true, no_userns())
            .map(|i| i.gaps())
            .unwrap_or_default();
        let texts: Vec<String> = gaps.iter().map(ToString::to_string).collect();
        assert_eq!(
            texts,
            vec![
                "the file system is not walled off: the kernel has no Landlock, and user \
                 namespaces are not available (the map writer entering a new user namespace \
                 failed with error 1)"
                    .to_owned(),
                "the network is not walled off: the kernel has no Landlock (ABI 4 is needed), \
                 and user namespaces are not available (the map writer entering a new user \
                 namespace failed with error 1)"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn the_facts_name_the_step_that_failed() {
        let isolation = isolation(Some(7), true, no_userns()).expect("it is locked in");
        assert_eq!(
            isolation.facts(),
            LockFacts::Linux(LinuxFacts {
                landlock_abi: Some(7),
                seccomp: true,
                namespaces: NamespaceFacts::NotEntered,
                namespace_failure: Some(NamespaceFailure {
                    step: "the map writer entering a new user namespace",
                    errno: 1,
                }),
            })
        );
    }

    const WINDOWS: SandboxReport = SandboxReport::Windows {
        container: true,
        capabilities: 0,
        restricted: true,
        job: true,
        mitigations: WindowsFacts::MITIGATIONS,
        tried: WindowsFacts::TRIED,
    };
    const MACOS: SandboxReport = SandboxReport::Macos {
        profile: true,
        tried: MacosFacts::TRIED_SYSTEM_FILE
            | MacosFacts::TRIED_CONNECTION
            | MacosFacts::TRIED_PROGRAM,
    };

    #[test]
    fn a_whole_lock_is_full_on_the_other_systems_and_has_no_gap() {
        for report in [WINDOWS, MACOS] {
            let isolation = Isolation::from_report(&report).expect("it is locked in");
            assert_eq!(isolation.level(), IsolationLevel::Full);
            assert_eq!(isolation.gaps(), Vec::new());
            assert_eq!(*isolation.report(), report);
        }
    }

    /// There is no reduced lock there, so nothing may come of it that a user's permission opens.
    #[test]
    fn a_lock_with_a_part_missing_is_none_on_the_other_systems() {
        let windows = |container, capabilities, restricted, job, mitigations, tried| {
            Isolation::from_report(&SandboxReport::Windows {
                container,
                capabilities,
                restricted,
                job,
                mitigations,
                tried,
            })
        };
        let (all, tried) = (WindowsFacts::MITIGATIONS, WindowsFacts::TRIED);
        assert!(windows(true, 0, true, true, all, tried).is_some());
        for lacking in [
            windows(false, 0, true, true, all, tried),
            windows(true, 1, true, true, all, tried),
            windows(true, 0, false, true, all, tried),
            windows(true, 0, true, false, all, tried),
            windows(true, 0, true, true, all & !1, tried),
            windows(true, 0, true, true, all, 0),
        ] {
            assert_eq!(lacking, None);
        }
        for tried in [
            MacosFacts::TRIED_SYSTEM_FILE | MacosFacts::TRIED_PROGRAM,
            MacosFacts::TRIED_CONNECTION | MacosFacts::TRIED_PROGRAM,
            MacosFacts::TRIED_SYSTEM_FILE | MacosFacts::TRIED_CONNECTION,
        ] {
            let report = SandboxReport::Macos {
                profile: true,
                tried,
            };
            assert_eq!(Isolation::from_report(&report), None, "{tried:#b}");
        }
        assert_eq!(
            Isolation::from_report(&SandboxReport::Macos {
                profile: false,
                tried: u8::MAX
            }),
            None
        );
    }

    /// Both crates name the bits; a report carries them as they are.
    #[test]
    fn the_report_and_the_sandbox_mean_the_same_by_a_bit() {
        use asya_connect_ipc::report_bits::{macos, windows};
        assert_eq!(
            WindowsFacts::MITIGATIONS,
            windows::MITIGATION_NO_WIN32K
                | windows::MITIGATION_NO_DYNAMIC_CODE
                | windows::MITIGATION_NO_CHILD_PROCESS
                | windows::MITIGATION_SIGNED_LIBRARIES
                | windows::MITIGATION_NO_EXTENSION_POINTS
        );
        assert_eq!(
            WindowsFacts::TRIED,
            windows::TRIED_SYSTEM_FILE | windows::TRIED_DYNAMIC_CODE
        );
        assert_eq!(MacosFacts::TRIED_SYSTEM_FILE, macos::TRIED_SYSTEM_FILE);
        assert_eq!(MacosFacts::TRIED_HOME, macos::TRIED_HOME);
        assert_eq!(MacosFacts::TRIED_CONNECTION, macos::TRIED_CONNECTION);
        assert_eq!(MacosFacts::TRIED_PROGRAM, macos::TRIED_PROGRAM);
    }
}
