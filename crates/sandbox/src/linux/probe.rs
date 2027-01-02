//! What the running kernel offers the sandbox, for Settings → Security in the main process.
//!
//! It is a **forecast**, read from the documented switches before any worker runs, for showing
//! what to expect; it never decides anything. The authoritative answer is what
//! [`confine`](crate::linux::confine) got in a worker (the [`SandboxReport`](crate::linux::SandboxReport):
//! the Landlock ABI enforced and the [`NamespaceReport`](crate::linux::NamespaceReport), which tries and
//! records what failed), and the main process applies the isolation rule to those facts with
//! [`Walls::from_facts`](crate::Walls::from_facts).

use std::path::Path;

use super::ruleset;
use crate::{KernelSupport, UserNamespaceSupport};

fn read_number(path: &str) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn user_namespaces(
    flatpak: bool,
    max_user_namespaces: Option<u64>,
    unprivileged_userns_clone: Option<u64>,
    apparmor_restrict: Option<u64>,
) -> UserNamespaceSupport {
    if flatpak {
        UserNamespaceSupport::InsideFlatpak
    } else if max_user_namespaces == Some(0) {
        UserNamespaceSupport::DisabledBySysctl
    } else if unprivileged_userns_clone == Some(0) {
        UserNamespaceSupport::DisabledForUsers
    } else if apparmor_restrict == Some(1) {
        UserNamespaceSupport::RestrictedByAppArmor
    } else {
        UserNamespaceSupport::Available
    }
}

/// Forecasts what the kernel offers (module documentation: a worker's report is the
/// authoritative answer). It reads three small files under `/proc/sys`; call it from a blocking
/// context (`spawn_blocking`), not on an async runtime thread.
pub fn probe() -> KernelSupport {
    KernelSupport {
        landlock_abi: ruleset::kernel_abi(),
        user_namespaces: user_namespaces(
            Path::new("/.flatpak-info").exists(),
            read_number("/proc/sys/user/max_user_namespaces"),
            read_number("/proc/sys/kernel/unprivileged_userns_clone"),
            read_number("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_switch_is_recognised() {
        use UserNamespaceSupport as U;
        assert_eq!(user_namespaces(false, Some(1000), None, None), U::Available);
        assert_eq!(user_namespaces(false, None, None, None), U::Available);
        assert_eq!(
            user_namespaces(true, Some(1000), None, None),
            U::InsideFlatpak
        );
        assert_eq!(
            user_namespaces(false, Some(0), None, None),
            U::DisabledBySysctl
        );
        assert_eq!(
            user_namespaces(false, Some(10), Some(0), None),
            U::DisabledForUsers
        );
        assert_eq!(
            user_namespaces(false, Some(10), Some(1), Some(1)),
            U::RestrictedByAppArmor
        );
        assert_eq!(
            user_namespaces(false, Some(10), Some(1), Some(0)),
            U::Available
        );
    }

    #[test]
    fn full_isolation_needs_landlock_4_or_user_namespaces() {
        let support = |landlock_abi, user_namespaces| KernelSupport {
            landlock_abi,
            user_namespaces,
        };
        let none = UserNamespaceSupport::DisabledBySysctl;
        let available = UserNamespaceSupport::Available;
        assert!(support(Some(4), none).full_isolation_possible());
        assert!(support(Some(11), none).full_isolation_possible());
        assert!(!support(Some(3), none).full_isolation_possible());
        assert!(!support(None, none).full_isolation_possible());
        assert!(support(None, available).full_isolation_possible());
    }

    #[test]
    fn this_machine_is_probed() {
        // The development machine and CI both have Landlock.
        assert!(probe().landlock_abi.is_some());
    }
}
