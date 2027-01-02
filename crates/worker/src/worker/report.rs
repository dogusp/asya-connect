//! What the worker tells the main process: its confinement, and the detail of a fatal error.

use asya_connect_ipc::{
    BoundedString, LandlockStatus, MAX_FATAL_DETAIL_BYTES, NamespaceStatus, SandboxReport,
};
use asya_connect_sandbox::{LinuxFacts, LockFacts, NamespaceFacts};
use asya_connect_worker::namespace_step;

/// The report sent in `Ready`: the facts of the lock, never a verdict (the main process works out the
/// walls from them, and asks the system besides).
pub(crate) fn to_ipc(facts: &LockFacts) -> SandboxReport {
    match facts {
        LockFacts::Linux(facts) => linux(facts),
        LockFacts::Windows(facts) => SandboxReport::Windows {
            container: facts.container,
            capabilities: facts.capabilities,
            restricted: facts.restricted,
            job: facts.job,
            mitigations: facts.mitigations,
            tried: facts.tried,
        },
        LockFacts::Macos(facts) => SandboxReport::Macos {
            profile: facts.profile,
            tried: facts.tried,
        },
    }
}

fn linux(facts: &LinuxFacts) -> SandboxReport {
    SandboxReport::Linux {
        landlock: landlock_status(facts.landlock_abi),
        seccomp: facts.seccomp,
        namespaces: namespace_status(
            facts.namespaces,
            facts
                .namespace_failure
                .map(|failure| (failure.step, failure.errno)),
        ),
    }
}

fn landlock_status(enforced_abi: Option<u32>) -> LandlockStatus {
    match enforced_abi {
        // An ABI above 255 does not exist yet; saturating keeps "at least this new" true.
        Some(abi) => LandlockStatus::Enforced {
            abi: u8::try_from(abi).unwrap_or(u8::MAX),
        },
        None => LandlockStatus::NotEnforced,
    }
}

/// The namespace facts as the sandbox states them, with the step that failed by its code.
fn namespace_status(facts: NamespaceFacts, failure: Option<(&str, i32)>) -> NamespaceStatus {
    let (step, errno) = failure.map_or((0, 0), |(step, errno)| (namespace_step::code(step), errno));
    match facts {
        NamespaceFacts::NotUsed => NamespaceStatus::NotUsed,
        NamespaceFacts::NotEntered => NamespaceStatus::NotEntered { step, errno },
        NamespaceFacts::NetworkOnly => NamespaceStatus::NetworkOnly { step, errno },
        NamespaceFacts::Full => NamespaceStatus::Full,
    }
}

/// An error and its sources, as one line for Show log, cut to what a report may carry. Errors
/// here come from the sandbox, the channel and the runtime: they name steps and system errors,
/// never credentials or session content.
pub(crate) fn detail(error: &dyn std::error::Error) -> BoundedString<MAX_FATAL_DETAIL_BYTES> {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    BoundedString::truncating(&text)
}

#[cfg(test)]
mod tests {
    use asya_connect_sandbox::{MacosFacts, WindowsFacts};

    use super::*;

    #[test]
    fn every_fact_arrives_as_it_is() {
        let facts = WindowsFacts {
            container: true,
            capabilities: 3,
            restricted: false,
            job: true,
            mitigations: WindowsFacts::MITIGATION_NO_WIN32K,
            tried: WindowsFacts::TRIED,
        };
        assert_eq!(
            to_ipc(&LockFacts::Windows(facts)),
            SandboxReport::Windows {
                container: true,
                capabilities: 3,
                restricted: false,
                job: true,
                mitigations: WindowsFacts::MITIGATION_NO_WIN32K,
                tried: WindowsFacts::TRIED,
            }
        );
        let facts = MacosFacts {
            profile: true,
            tried: MacosFacts::TRIED_HOME,
        };
        assert_eq!(
            to_ipc(&LockFacts::Macos(facts)),
            SandboxReport::Macos {
                profile: true,
                tried: MacosFacts::TRIED_HOME,
            }
        );
        // A filter that is missing is said, and never taken for granted.
        for seccomp in [false, true] {
            let facts = LinuxFacts {
                landlock_abi: None,
                seccomp,
                namespaces: NamespaceFacts::NotUsed,
                namespace_failure: None,
            };
            assert_eq!(
                to_ipc(&LockFacts::Linux(facts)),
                SandboxReport::Linux {
                    landlock: LandlockStatus::NotEnforced,
                    seccomp,
                    namespaces: NamespaceStatus::NotUsed,
                }
            );
        }
    }

    #[test]
    fn landlock_is_reported_by_its_abi() {
        assert_eq!(
            landlock_status(Some(7)),
            LandlockStatus::Enforced { abi: 7 }
        );
        assert_eq!(landlock_status(None), LandlockStatus::NotEnforced);
        assert_eq!(
            landlock_status(Some(1000)),
            LandlockStatus::Enforced { abi: u8::MAX }
        );
    }

    #[test]
    fn namespaces_are_reported_as_facts() {
        assert_eq!(
            namespace_status(NamespaceFacts::Full, None),
            NamespaceStatus::Full
        );
        assert_eq!(
            namespace_status(NamespaceFacts::NotUsed, None),
            NamespaceStatus::NotUsed
        );
        assert_eq!(
            namespace_status(NamespaceFacts::NetworkOnly, Some(("pivot_root", 1))),
            NamespaceStatus::NetworkOnly {
                step: namespace_step::code("pivot_root"),
                errno: 1
            }
        );
        assert_eq!(
            namespace_status(
                NamespaceFacts::NotEntered,
                Some((asya_connect_sandbox::NAMESPACE_STEPS[0], 22))
            ),
            NamespaceStatus::NotEntered { step: 1, errno: 22 }
        );
        assert_eq!(
            namespace_status(
                NamespaceFacts::NotEntered,
                Some(("a step from the future", 5))
            ),
            NamespaceStatus::NotEntered { step: 0, errno: 5 }
        );
    }

    #[derive(Debug, thiserror::Error)]
    #[error("outer")]
    struct Outer(#[source] std::io::Error);

    #[test]
    fn the_detail_carries_the_chain_within_the_limit() {
        let error = Outer(std::io::Error::other("the cause"));
        assert_eq!(detail(&error).as_str(), "outer: the cause");

        #[derive(Debug, thiserror::Error)]
        #[error("{0}")]
        struct Long(String);
        let long = detail(&Long("é".repeat(MAX_FATAL_DETAIL_BYTES)));
        assert!(long.len() <= MAX_FATAL_DETAIL_BYTES);
    }
}
