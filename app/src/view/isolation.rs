//! How sessions are locked in on this computer, in words: for `asya-connect --check-isolation`, and for
//! Settings, Security, once its Check asks [`asya_connect_core::check_isolation`].
//!
//! Every word comes from what a session's process achieved. What is not known is not said.

use std::fmt::{Display, Write as _};

use asya_connect_core::{CheckError, Isolation, IsolationLevel};
use asya_connect_sandbox::{
    LinuxFacts, LockFacts, MacosFacts, NamespaceFacts, Walls, WindowsFacts, walls,
};

/// The exit status of `--check-isolation` when every session is fully locked in.
pub const EXIT_FULL: u8 = 0;
/// When no session's process could be started and locked in.
pub const EXIT_NONE: u8 = 1;
/// When a wall is missing (Linux only). Not 2, which is a command line that is not understood.
pub const EXIT_REDUCED: u8 = 3;

/// The exit status that says `level`.
#[must_use]
pub fn exit_status(level: IsolationLevel) -> u8 {
    match level {
        IsolationLevel::Full => EXIT_FULL,
        IsolationLevel::Reduced => EXIT_REDUCED,
    }
}

/// What `--check-isolation` prints: one fact in each line, as `name: value`. The trials of the packages read
/// these lines (`packaging/`), so they stay as they are.
#[must_use]
pub fn report(isolation: &Isolation) -> String {
    lines(isolation.level(), &isolation.gaps(), &isolation.facts())
}

fn lines(level: IsolationLevel, gaps: &[impl Display], facts: &LockFacts) -> String {
    let mut text = String::new();
    let mut line = |name: &str, value: &dyn Display| {
        // Writing into a text does not fail.
        let _ = writeln!(text, "{name}: {value}");
    };
    line(
        "isolation",
        &match level {
            IsolationLevel::Full => "full",
            IsolationLevel::Reduced => "reduced",
        },
    );
    for gap in gaps {
        line("gap", gap);
    }
    match facts {
        LockFacts::Linux(facts) => {
            match facts.landlock_abi {
                Some(abi) => line("landlock", &format_args!("ABI {abi}")),
                None => line("landlock", &"no"),
            }
            line("seccomp", &yes(facts.seccomp));
            line("namespaces", &namespaces(facts));
        }
        LockFacts::Windows(facts) => {
            line("container", &yes(facts.container));
            line("capabilities", &facts.capabilities);
            let less = facts.tried & WindowsFacts::SAID_LESS_PRIVILEGED != 0;
            line(
                "less privileged",
                &if less {
                    "yes"
                } else {
                    "this Windows does not say"
                },
            );
            line("restricted token", &yes(facts.restricted));
            line("job", &yes(facts.job));
            line("mitigations", &named(facts.mitigations, &MITIGATIONS));
            line("refused", &named(facts.tried.into(), &WINDOWS_TRIED));
        }
        LockFacts::Macos(facts) => {
            line("profile", &yes(facts.profile));
            line("refused", &named(facts.tried.into(), &MACOS_TRIED));
        }
    }
    text
}

const MITIGATIONS: [(u32, &str); 5] = [
    (WindowsFacts::MITIGATION_NO_WIN32K, "no window system calls"),
    (
        WindowsFacts::MITIGATION_NO_DYNAMIC_CODE,
        "no new executable memory",
    ),
    (
        WindowsFacts::MITIGATION_NO_CHILD_PROCESS,
        "no child processes",
    ),
    (
        WindowsFacts::MITIGATION_SIGNED_LIBRARIES,
        "only Microsoft's libraries",
    ),
    (
        WindowsFacts::MITIGATION_NO_EXTENSION_POINTS,
        "no extension points",
    ),
];

/// What the process tried once it was locked in, and was refused as it must be.
const WINDOWS_TRIED: [(u32, &str); 2] = [
    (WindowsFacts::TRIED_SYSTEM_FILE as u32, "a system file"),
    (WindowsFacts::TRIED_DYNAMIC_CODE as u32, "executable memory"),
];
const MACOS_TRIED: [(u32, &str); 4] = [
    (MacosFacts::TRIED_SYSTEM_FILE as u32, "a system file"),
    (MacosFacts::TRIED_HOME as u32, "the home folder"),
    (MacosFacts::TRIED_CONNECTION as u32, "a connection"),
    (MacosFacts::TRIED_PROGRAM as u32, "another program"),
];

fn yes(fact: bool) -> &'static str {
    if fact { "yes" } else { "no" }
}

fn named(bits: u32, names: &[(u32, &'static str)]) -> String {
    let set: Vec<_> = names
        .iter()
        .filter(|(bit, _)| bits & bit != 0)
        .map(|(_, name)| *name)
        .collect();
    if set.is_empty() {
        "nothing".to_owned()
    } else {
        set.join(", ")
    }
}

/// What the namespaces achieved, with the step that failed and the system's number for why.
fn namespaces(facts: &LinuxFacts) -> String {
    let achieved = match facts.namespaces {
        NamespaceFacts::Full => "yes",
        NamespaceFacts::NetworkOnly => "only the network's",
        NamespaceFacts::NotEntered => "no",
        NamespaceFacts::NotUsed => "not used",
    };
    match facts.namespace_failure {
        Some(failure) => format!("{achieved} ({}: error {})", failure.step, failure.errno),
        None => achieved.to_owned(),
    }
}

/// Why no session's process could be started, with every cause, in one line.
#[must_use]
pub fn failure(error: &CheckError) -> String {
    let mut text = format!("no session can start on this computer: {error}");
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        // Writing into a text does not fail.
        let _ = write!(text, ": {cause}");
        source = cause.source();
    }
    text
}

/// The headline of the card in Settings. `None` is a check without a result ([`CheckError`]); `allowed`
/// says whether the user allowed weaker isolation.
#[must_use]
pub fn title(level: Option<IsolationLevel>, allowed: bool) -> &'static str {
    match level {
        Some(IsolationLevel::Full) => "Every session is locked in",
        Some(IsolationLevel::Reduced) if allowed => "Sessions are only partly locked in",
        Some(IsolationLevel::Reduced) | None => "Sessions can't start on this computer",
    }
}

/// One thing a server that takes over its session would need, in the list under the headline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wall {
    /// Whether it is walled off.
    pub stands: bool,
    /// What the user reads.
    pub words: &'static str,
    /// What holds it, by the system's names, or what it would need.
    pub by: &'static str,
}

/// The list under the headline.
#[must_use]
pub fn wall_list(facts: &LockFacts) -> [Wall; 3] {
    let stand = walls(facts);
    let (files, network, rest) = match facts {
        LockFacts::Linux(facts) => {
            let root = facts.namespaces == NamespaceFacts::Full;
            let files = match (facts.landlock_abi, root) {
                (Some(_), true) => "Landlock, empty root",
                (Some(_), false) => "Landlock",
                (None, true) => "empty root",
                (None, false) => "needs Landlock",
            };
            let landlock = Walls::from_facts(facts.landlock_abi, NamespaceFacts::NotUsed).network;
            let own = Walls::from_facts(None, facts.namespaces).network;
            let network = match (landlock, own) {
                (true, true) => "Landlock, network namespace",
                (true, false) => "Landlock",
                (false, true) => "network namespace",
                (false, false) => "needs Linux 6.7",
            };
            (files, network, (facts.seccomp, "seccomp"))
        }
        LockFacts::Windows(facts) => ("AppContainer", "AppContainer", (facts.job, "Job object")),
        LockFacts::Macos(facts) => ("Seatbelt", "Seatbelt", (facts.profile, "Seatbelt")),
    };
    [
        Wall {
            stands: stand.file_system,
            words: if stand.file_system {
                "It can't reach your files"
            } else {
                "It could read your files"
            },
            by: files,
        },
        Wall {
            stands: stand.network,
            words: if stand.network {
                "It can't open connections of its own"
            } else {
                "It could open connections of its own"
            },
            by: network,
        },
        Wall {
            stands: rest.0,
            words: if rest.0 {
                "It can't start programs or look into others"
            } else {
                "It could start programs or look into others"
            },
            by: rest.1,
        },
    ]
}

#[cfg(test)]
mod tests {
    use asya_connect_sandbox::NamespaceFailure;

    use super::*;

    const NO_GAP: [&str; 0] = [];
    const LINUX: LinuxFacts = LinuxFacts {
        landlock_abi: Some(7),
        seccomp: true,
        namespaces: NamespaceFacts::Full,
        namespace_failure: None,
    };
    /// As in Flatpak's own sandbox.
    const NO_NAMESPACES: LinuxFacts = LinuxFacts {
        namespaces: NamespaceFacts::NotEntered,
        namespace_failure: Some(NamespaceFailure {
            step: "the map writer entering a new user namespace",
            errno: 1,
        }),
        ..LINUX
    };
    const WINDOWS: WindowsFacts = WindowsFacts {
        container: true,
        capabilities: 0,
        restricted: true,
        job: true,
        mitigations: WindowsFacts::MITIGATIONS,
        tried: WindowsFacts::TRIED | WindowsFacts::SAID_LESS_PRIVILEGED,
    };
    const MACOS: MacosFacts = MacosFacts {
        profile: true,
        tried: MacosFacts::TRIED_SYSTEM_FILE
            | MacosFacts::TRIED_HOME
            | MacosFacts::TRIED_CONNECTION
            | MacosFacts::TRIED_PROGRAM,
    };

    fn full(facts: LockFacts) -> String {
        lines(IsolationLevel::Full, &NO_GAP, &facts)
    }

    #[test]
    fn a_whole_lock_on_linux() {
        assert_eq!(
            full(LockFacts::Linux(LINUX)),
            "isolation: full\nlandlock: ABI 7\nseccomp: yes\nnamespaces: yes\n"
        );
        assert_eq!(
            full(LockFacts::Linux(NO_NAMESPACES)),
            "isolation: full\nlandlock: ABI 7\nseccomp: yes\n\
             namespaces: no (the map writer entering a new user namespace: error 1)\n"
        );
    }

    #[test]
    fn what_is_missing_on_linux_is_said_with_its_reason() {
        let facts = LinuxFacts {
            landlock_abi: None,
            namespaces: NamespaceFacts::NetworkOnly,
            namespace_failure: Some(NamespaceFailure {
                step: "mounting the new root",
                errno: 13,
            }),
            ..LINUX
        };
        let gaps = ["the file system is not walled off: made up"];
        assert_eq!(
            lines(IsolationLevel::Reduced, &gaps, &LockFacts::Linux(facts)),
            "isolation: reduced\n\
             gap: the file system is not walled off: made up\n\
             landlock: no\n\
             seccomp: yes\n\
             namespaces: only the network's (mounting the new root: error 13)\n"
        );
        let unused = LinuxFacts {
            namespaces: NamespaceFacts::NotUsed,
            ..LINUX
        };
        assert_eq!(namespaces(&unused), "not used");
    }

    #[test]
    fn a_whole_lock_on_windows() {
        assert_eq!(
            full(LockFacts::Windows(WINDOWS)),
            "isolation: full\n\
             container: yes\n\
             capabilities: 0\n\
             less privileged: yes\n\
             restricted token: yes\n\
             job: yes\n\
             mitigations: no window system calls, no new executable memory, no child processes, \
             only Microsoft's libraries, no extension points\n\
             refused: a system file, executable memory\n"
        );
        let older = WindowsFacts {
            tried: WindowsFacts::TRIED,
            ..WINDOWS
        };
        let text = full(LockFacts::Windows(older));
        assert!(
            text.contains("\nless privileged: this Windows does not say\n"),
            "{text}"
        );
    }

    #[test]
    fn a_whole_lock_on_a_mac() {
        assert_eq!(
            full(LockFacts::Macos(MACOS)),
            "isolation: full\n\
             profile: yes\n\
             refused: a system file, the home folder, a connection, another program\n"
        );
        assert_eq!(named(0, &MACOS_TRIED), "nothing");
    }

    #[test]
    fn the_exit_status_tells_the_levels_apart() {
        assert_eq!(exit_status(IsolationLevel::Full), 0);
        assert_eq!(exit_status(IsolationLevel::Reduced), 3);
        assert_eq!(EXIT_NONE, 1);
    }

    #[test]
    fn a_failure_is_told_with_its_cause() {
        let cause = std::io::Error::other("the cause");
        let error = CheckError::Locate(asya_connect_core::LocateError::OwnPath(cause));
        assert_eq!(
            failure(&error),
            "no session can start on this computer: could not find where Asya Connect itself is \
             installed: the cause"
        );
    }

    #[test]
    fn the_settings_name_every_state() {
        use IsolationLevel::{Full, Reduced};
        for allowed in [true, false] {
            assert_eq!(title(Some(Full), allowed), "Every session is locked in");
            assert_eq!(
                title(None, allowed),
                "Sessions can't start on this computer"
            );
        }
        assert_eq!(
            title(Some(Reduced), true),
            "Sessions are only partly locked in"
        );
        assert_eq!(
            title(Some(Reduced), false),
            "Sessions can't start on this computer"
        );
    }

    #[test]
    fn the_settings_list_what_holds_each_wall() {
        let list = |facts| wall_list(&facts).map(|wall| (wall.stands, wall.by));
        assert_eq!(
            list(LockFacts::Linux(LINUX)),
            [
                (true, "Landlock, empty root"),
                (true, "Landlock, network namespace"),
                (true, "seccomp")
            ]
        );
        assert_eq!(
            list(LockFacts::Linux(NO_NAMESPACES)),
            [(true, "Landlock"), (true, "Landlock"), (true, "seccomp")]
        );
        let older = |landlock_abi, namespaces| {
            LockFacts::Linux(LinuxFacts {
                landlock_abi,
                namespaces,
                ..LINUX
            })
        };
        // Landlock before ABI 4 knows nothing of the network.
        assert_eq!(
            list(older(Some(3), NamespaceFacts::NotEntered)),
            [
                (true, "Landlock"),
                (false, "needs Linux 6.7"),
                (true, "seccomp")
            ]
        );
        assert_eq!(
            list(older(None, NamespaceFacts::NetworkOnly)),
            [
                (false, "needs Landlock"),
                (true, "network namespace"),
                (true, "seccomp")
            ]
        );
        assert_eq!(
            list(older(None, NamespaceFacts::Full)),
            [
                (true, "empty root"),
                (true, "network namespace"),
                (true, "seccomp")
            ]
        );
        assert_eq!(
            list(LockFacts::Windows(WINDOWS)),
            [
                (true, "AppContainer"),
                (true, "AppContainer"),
                (true, "Job object")
            ]
        );
        assert_eq!(list(LockFacts::Macos(MACOS)), [(true, "Seatbelt"); 3]);
    }
}
