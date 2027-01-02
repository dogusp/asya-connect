//! The crate's interface on Linux, on top of this folder's own, larger one: [`lock`] is
//! [`confine`](super::confine::confine) with the policy of a role.

use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use rustix::fs::OFlags;

use super::confine::confine;
use super::error::Error;
use super::policy::Policy;
use super::report::{NamespaceReport, SandboxReport};
use super::spawn::{Worker, WorkerCommand};
use super::{hygiene as steps, probe};
use crate::{
    CHANNEL_NUMBER, FIRST_FOLDER_NUMBER, KernelSupport, LinuxFacts, LockFacts, LockPart, Lockdown,
    NamespaceFacts, ProcessError, SpawnError, Support, Why, open_files,
};

/// No link as the last part of a path. Links further up do no harm here: what a worker may use is
/// decided by the descriptor, never by the path.
pub(super) const NO_LINKS: OFlags = OFlags::NOFOLLOW;

/// Where an open file is.
pub(super) fn real_path(fd: &OwnedFd) -> io::Result<PathBuf> {
    let path = rustix::fs::readlinkat(
        rustix::fs::CWD,
        format!("/proc/self/fd/{}", fd.as_raw_fd()),
        Vec::new(),
    )?;
    Ok(PathBuf::from(std::ffi::OsString::from_vec(
        path.into_bytes(),
    )))
}

/// See [`hygiene`](crate::hygiene). [`confine`] does this again and looks for a tracer.
pub(crate) fn hygiene() -> Result<(), ProcessError> {
    steps::no_dumps().map_err(|error| {
        let (step, source) = match error {
            Error::Step { step, source } => (step, source),
            other => (
                "turning memory dumps off",
                io::Error::other(other.to_string()),
            ),
        };
        ProcessError::Hygiene { step, source }
    })
}

/// See [`lock`](crate::lock).
pub(crate) fn lock(what: &Lockdown<'_>, without: Option<LockPart>) -> Result<LockFacts, Error> {
    let report = confine(&leave_out(policy(what), without))?;
    Ok(LockFacts::Linux(facts(&report)))
}

fn policy<'a>(what: &'a Lockdown<'_>) -> Policy<'a> {
    let mut policy = Policy::new()
        .keep_fd(what.channel.as_fd())
        .memory(what.role.memory())
        .max_open_files(what.open_files());
    for folder in what.folders {
        policy = policy.allow_dir(folder.handle.as_fd(), folder.access);
    }
    if what.allow_reduced {
        policy = policy.allow_reduced_isolation();
    }
    policy
}

fn leave_out(mut policy: Policy<'_>, without: Option<LockPart>) -> Policy<'_> {
    match without {
        Some(LockPart::Walls) => {
            policy.landlock = false;
            policy.namespaces = false;
        }
        Some(LockPart::Filter) => policy.seccomp = false,
        // Linux tries nothing: the kernel's answers to the calls that lock are its word.
        // The other parts are Windows'.
        Some(_) | None => {}
    }
    policy
}

fn facts(report: &SandboxReport) -> LinuxFacts {
    LinuxFacts {
        landlock_abi: report
            .landlock
            .as_ref()
            .map(|landlock| landlock.enforced_abi),
        seccomp: report.seccomp.installed,
        namespaces: report
            .namespaces
            .as_ref()
            .map_or(NamespaceFacts::NotUsed, NamespaceReport::facts),
        namespace_failure: report
            .namespaces
            .as_ref()
            .and_then(|namespaces| namespaces.failure),
    }
}

/// See [`support`](crate::support).
pub(crate) fn support() -> Support {
    forecast(probe::probe())
}

fn forecast(kernel: KernelSupport) -> Support {
    if kernel.full_isolation_possible() {
        Support::Full
    } else {
        Support::Reduced(Why::Kernel(kernel))
    }
}

/// See [`WorkerCommand::spawn`](crate::WorkerCommand::spawn), which checked the numbers.
pub(crate) fn start(command: crate::WorkerCommand) -> Result<Worker, SpawnError> {
    let mut inner = WorkerCommand::with_program(&command.program);
    inner
        .memory(command.role.memory())
        .open_files(open_files::of(command.role, command.session));
    for arg in command.args {
        inner.arg(arg);
    }
    let channel = command.channel.ok_or(SpawnError::NoChannel)?;
    inner.fd(CHANNEL_NUMBER, channel);
    for (number, folder) in (FIRST_FOLDER_NUMBER..).zip(command.folders) {
        inner.fd(number, folder.handle);
    }
    inner.spawn()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::SyscallGroup;
    use crate::{
        DirAccess, GrantedFolder, LockRole, NamespaceFailure, SessionKind, UserNamespaceSupport,
        walls,
    };

    fn lockdown<'a>(
        role: LockRole,
        channel: &'a OwnedFd,
        folders: &'a [GrantedFolder],
    ) -> Lockdown<'a> {
        Lockdown {
            role,
            session: SessionKind::default(),
            channel: channel.as_fd(),
            folders,
            allow_reduced: false,
        }
    }

    #[test]
    fn a_role_gets_what_it_needs_and_no_more() {
        let channel = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
        let folder = GrantedFolder::open(&std::env::temp_dir(), DirAccess::ReadOnly).unwrap();
        let folders = [folder];
        for role in [LockRole::Session, LockRole::Import, LockRole::VaultClient] {
            let what = lockdown(role, &channel, &[]);
            let policy = policy(&what);
            assert!(policy.syscall_groups().is_empty(), "{role:?}");
            assert_eq!(policy.memory, role.memory());
            assert_eq!(policy.max_open_files, 128, "{role:?}");
            assert_eq!(policy.kept_fds(), {
                let mut kept = vec![0, 1, 2, channel.as_raw_fd()];
                kept.sort_unstable();
                kept.dedup();
                kept
            });
            assert!(policy.landlock && policy.seccomp && policy.namespaces && !policy.dumpable);
            assert_eq!(policy.reduced, crate::ReducedIsolation::Refuse);
        }
        let what = lockdown(LockRole::Session, &channel, &folders);
        assert_eq!(
            policy(&what)
                .syscall_groups()
                .into_iter()
                .collect::<Vec<_>>(),
            [SyscallGroup::FolderFiles]
        );
        let allowed = Lockdown {
            allow_reduced: true,
            ..lockdown(LockRole::Session, &channel, &[])
        };
        assert_eq!(policy(&allowed).reduced, crate::ReducedIsolation::Allow);
    }

    #[test]
    fn a_kind_of_session_changes_its_open_files_and_nothing_else() {
        let channel = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
        let of = |role, session| Lockdown {
            session,
            ..lockdown(role, &channel, &[])
        };
        let usual = of(LockRole::Session, SessionKind::Remote);
        for (role, session, files) in [
            (LockRole::Session, SessionKind::Ssh, 384),
            (LockRole::Session, SessionKind::SshHop, 128),
            (LockRole::Session, SessionKind::Remote, 128),
            (LockRole::VaultClient, SessionKind::Ssh, 128),
            (LockRole::Import, SessionKind::Ssh, 128),
        ] {
            let what = of(role, session);
            let policy = policy(&what);
            assert_eq!(policy.max_open_files, files, "{role:?} {session:?}");
            assert_eq!(policy.memory, role.memory());
            assert_eq!(
                policy.syscall_groups(),
                super::policy(&usual).syscall_groups()
            );
            assert!(policy.landlock && policy.seccomp && policy.namespaces && !policy.dumpable);
        }
    }

    #[test]
    fn a_kernel_without_walls_is_reduced_and_never_full() {
        let kernel = |landlock_abi, user_namespaces| KernelSupport {
            landlock_abi,
            user_namespaces,
        };
        let poor = kernel(Some(3), UserNamespaceSupport::DisabledBySysctl);
        assert_eq!(forecast(poor), Support::Reduced(Why::Kernel(poor)));
        let good = kernel(Some(4), UserNamespaceSupport::DisabledBySysctl);
        assert_eq!(forecast(good), Support::Full);
    }

    #[test]
    fn the_facts_are_what_the_report_says() {
        let failure = NamespaceFailure {
            step: "sethostname",
            errno: libc::EPERM,
        };
        let report = SandboxReport {
            isolation: crate::Isolation::Reduced,
            landlock: None,
            namespaces: Some(NamespaceReport {
                created: true,
                user_namespace: true,
                empty_root: false,
                folders_bound: false,
                hostname_hidden: false,
                failure: Some(failure),
            }),
            seccomp: super::super::report::SeccompReport {
                installed: true,
                groups: Vec::new(),
                opens_refused: true,
            },
            bounding_set_cleared: true,
            max_open_files: 128,
            max_memory: 1 << 32,
            name_resolution: None,
        };
        let facts = facts(&report);
        assert_eq!(
            facts,
            LinuxFacts {
                landlock_abi: None,
                seccomp: true,
                namespaces: NamespaceFacts::NetworkOnly,
                namespace_failure: Some(failure),
            }
        );
        let walls = walls(&LockFacts::Linux(facts));
        assert!(walls.network && !walls.file_system);
    }

    #[test]
    fn an_open_folder_knows_where_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let fd = OwnedFd::from(std::fs::File::open(dir.path()).unwrap());
        assert_eq!(real_path(&fd).unwrap(), dir.path().canonicalize().unwrap());
    }
}
