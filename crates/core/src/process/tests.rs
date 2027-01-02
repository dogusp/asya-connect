//! What is the same on every system. What needs a process is tested with the system's own file, and
//! with real workers in `crates/worker/tests`.

use asya_connect_ipc::{LandlockStatus, NamespaceStatus, SandboxReport};
use asya_connect_sandbox::{Why, WindowsFacts};

use super::*;

/// The report of a worker that is locked in, on the system the tests run on.
pub(super) const LOCKED_IN: SandboxReport = if cfg!(target_os = "linux") {
    linux(true)
} else if cfg!(windows) {
    SandboxReport::Windows {
        container: true,
        capabilities: 0,
        restricted: true,
        job: true,
        mitigations: WindowsFacts::MITIGATIONS,
        tried: WindowsFacts::TRIED,
    }
} else {
    SandboxReport::Macos {
        profile: true,
        tried: u8::MAX,
    }
};

/// The report of one that is not.
pub(super) const NOT_LOCKED_IN: SandboxReport = if cfg!(target_os = "linux") {
    linux(false)
} else {
    SandboxReport::Macos {
        profile: false,
        tried: 0,
    }
};

const fn linux(seccomp: bool) -> SandboxReport {
    SandboxReport::Linux {
        landlock: LandlockStatus::Enforced { abi: 7 },
        seccomp,
        namespaces: NamespaceStatus::Full,
    }
}

/// Without a lock nothing starts, whatever the user allowed.
#[test]
fn what_a_computer_must_offer() {
    let why = || Why::FunctionMissing("a function");
    for reduced in [ReducedIsolation::Refuse, ReducedIsolation::Allow] {
        assert!(check_support(Support::Full, reduced).is_ok());
        assert!(matches!(
            check_support(Support::None(why()), reduced),
            Err(ProcessError::InsufficientIsolation { .. })
        ));
    }
    assert!(check_support(Support::Reduced(why()), ReducedIsolation::Allow).is_ok());
    assert!(matches!(
        check_support(Support::Reduced(why()), ReducedIsolation::Refuse),
        Err(ProcessError::InsufficientIsolation { .. })
    ));
}

#[test]
fn a_reports_wall_decides_and_not_the_process() {
    // Both are asked; this is the report's half.
    assert!(Isolation::from_report(&LOCKED_IN).is_some());
    assert!(Isolation::from_report(&NOT_LOCKED_IN).is_none());
}

#[test]
fn only_a_windows_that_says_nothing_of_the_container_is_noted() {
    let windows = |tried| SandboxReport::Windows {
        container: true,
        capabilities: 0,
        restricted: true,
        job: true,
        mitigations: WindowsFacts::MITIGATIONS,
        tried,
    };
    let said = WindowsFacts::SAID_LESS_PRIVILEGED;
    assert!(!leaves_the_container_open(&windows(said)));
    assert!(!leaves_the_container_open(&windows(
        WindowsFacts::TRIED | said
    )));
    assert!(leaves_the_container_open(&windows(WindowsFacts::TRIED)));
    // What another system says has no such bit.
    assert!(!leaves_the_container_open(&linux(true)));
    assert!(!leaves_the_container_open(&SandboxReport::Macos {
        profile: true,
        tried: 0,
    }));
}
