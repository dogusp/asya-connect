//! Locking this process in: finding out whether everything that it was started in is there, giving
//! up the start token, and the proof that this holds (docs/PORT.md 3.2).

use std::io;

use super::error::Error;
use super::inspect::{to_nobody, w1_may_be_less_privileged};
use super::parts::{DEMANDED, Parts};
use super::raw::{self, Asked};
use super::{made, tries};
use crate::{LockFacts, LockPart, LockRole, Lockdown, Support, Why, WindowsFacts};

/// See [`lock`](crate::lock). The order:
///
/// 1. each part that is set from outside is asked for; one that is missing is an error;
/// 2. a file of the system can be read now, or its later refusal would prove nothing;
/// 3. the start token is given up, the system says that it is gone, and the registry's library
///    forgets the keys it opened with it;
/// 4. what must fail is tried, each with the lock's own error.
///
/// `without` names a part that a test left out. It is then not asked of this process, but written
/// down as missing, and what rests on it is not tried.
///
/// The role says how much memory the job must allow at most; it is the one that the worker was
/// started with ([`WorkerCommand::role`](crate::WorkerCommand::role)). Nothing else in [`Lockdown`]
/// changes anything here, the kind of session neither, as Windows has no limit on open handles
/// (`open_files.rs`): a worker, whatever its role, gets everything as open handles, and the lock takes
/// away none that are open.
pub(crate) fn lock(what: &Lockdown<'_>, without: Option<LockPart>) -> Result<LockFacts, Error> {
    if !what.folders.is_empty() {
        return Err(Error::Folders(what.folders.len()));
    }
    let parts = Parts::without(without);
    let mut facts = look(parts, what.role.memory())?;

    let gives_up = parts.has(LockPart::Token) && parts.has(LockPart::StartToken);
    let tries = parts.has(LockPart::Tries);
    if gives_up {
        if tries {
            tries::look_at_system_file()?;
        }
        give_up_start_token()?;
        if tries {
            tries::try_system_file()?;
            facts.tried |= WindowsFacts::TRIED_SYSTEM_FILE;
        }
    } else {
        // `restricted` also says that the better token is gone.
        facts.restricted = false;
    }
    if tries
        && parts.has(LockPart::Mitigation(
            WindowsFacts::MITIGATION_NO_DYNAMIC_CODE,
        ))
    {
        tries::try_dynamic_code()?;
        facts.tried |= WindowsFacts::TRIED_DYNAMIC_CODE;
    }
    Ok(LockFacts::Windows(facts))
}

/// Asks for everything that was set from outside.
fn look(parts: Parts, memory: u64) -> Result<WindowsFacts, Error> {
    let demand = |part, what, there| demand(parts, part, what, there);

    let container = demand(
        LockPart::Container,
        "its container",
        raw::is_container(Asked::Own),
    )?;
    let (mut capabilities, mut tried) = (0, 0);
    if container {
        let count = raw::capabilities(Asked::Own).map_err(no_answer("its capabilities"))?;
        capabilities = u16::try_from(count).unwrap_or(u16::MAX);
        demand(
            LockPart::Container,
            "a container that has no capabilities",
            Ok(capabilities == 0),
        )?;
        let said =
            raw::less_privileged(Asked::Own).map_err(no_answer("a less privileged container"))?;
        demand(
            LockPart::Container,
            "a less privileged container",
            Ok(w1_may_be_less_privileged(said)),
        )?;
        tried |= said_less_privileged(said);
    }
    let restricted = demand(
        LockPart::Token,
        "a token that is allowed nothing",
        to_nobody(Asked::Own),
    )?;
    let job = demand(
        LockPart::Job,
        "the limits of its job",
        // Without a job there is nothing to ask for its limits.
        raw::in_a_job().and_then(|there| Ok(there && raw::own_job_limits()?.hold(memory))),
    )?;
    let mut mitigations = 0;
    for one in &DEMANDED {
        let flags = raw::mitigation_policy(None, one.policy);
        if demand(
            LockPart::Mitigation(one.fact),
            one.name,
            flags.map(|flags| one.in_force(flags)),
        )? {
            mitigations |= one.fact;
        }
    }
    Ok(WindowsFacts {
        container,
        capabilities,
        restricted,
        job,
        mitigations,
        tried,
    })
}

/// The bit of the facts for the system's answer: none if it does not know the question.
fn said_less_privileged(said: Option<bool>) -> u8 {
    if said == Some(true) {
        WindowsFacts::SAID_LESS_PRIVILEGED
    } else {
        0
    }
}

/// Whether a part is there. If it is not, that is an error, unless a test left it out.
fn demand(
    parts: Parts,
    part: LockPart,
    what: &'static str,
    there: io::Result<bool>,
) -> Result<bool, Error> {
    let there = there.map_err(no_answer(what))?;
    if there || !parts.has(part) {
        Ok(there)
    } else {
        Err(Error::Missing(what))
    }
}

fn no_answer(what: &'static str) -> impl Fn(io::Error) -> Error {
    move |source| Error::NoAnswer { what, source }
}

/// From here on this thread has the process's token, as every other one has had from its start.
/// Giving it up closes nothing that was opened with it; the one thing known to stay open behind our
/// back is what the registry's library remembers, so that is closed here. What else is left is
/// looked at by the test `only_what_was_given_is_open`.
fn give_up_start_token() -> Result<(), Error> {
    raw::revert().map_err(Error::StartToken)?;
    match raw::thread_has_token() {
        Ok(false) => raw::forget_registry().map_err(Error::Registry),
        Ok(true) => Err(Error::StartToken(io::Error::other("it is still there"))),
        Err(source) => Err(Error::StartToken(source)),
    }
}

/// See [`support`](crate::support). There is no lock with a part missing here. Whether the start
/// token can be made is only known with the worker's program.
pub(crate) fn support() -> Support {
    let parts: [(&'static str, fn() -> io::Result<()>); 3] = [
        ("the container", || made::open_container().map(drop)),
        ("the restricted token", || {
            let user = raw::user(Asked::Own)?.text()?;
            made::w1_process_token(&raw::own_token()?, &user).map(drop)
        }),
        ("the job", || {
            raw::limit_job(&raw::create_job()?, LockRole::Session.memory())
        }),
    ];
    for (what, make) in parts {
        if let Err(error) = make() {
            return Support::None(Why::Refused {
                what,
                // 0 if the error is one of ours.
                code: error.raw_os_error().unwrap_or(0).cast_unsigned(),
            });
        }
    }
    Support::Full
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DirAccess, GrantedFolder, SessionKind};
    use std::os::windows::io::{AsHandle, OwnedHandle};

    fn some_handle() -> OwnedHandle {
        let path = raw::system_folder().unwrap().join("ntdll.dll");
        std::fs::File::open(path).unwrap().into()
    }

    fn try_to_lock(
        folders: &[GrantedFolder],
        without: Option<LockPart>,
    ) -> Result<LockFacts, Error> {
        let channel = some_handle();
        let what = Lockdown {
            role: LockRole::Session,
            session: SessionKind::Ssh,
            channel: channel.as_handle(),
            folders,
            // It must make no difference.
            allow_reduced: true,
        };
        lock(&what, without)
    }

    #[test]
    fn this_computer_can_make_every_part() {
        assert_eq!(support(), Support::Full);
    }

    /// This process was started like any other.
    #[test]
    fn a_process_that_was_not_started_in_the_lock_is_not_locked() {
        assert!(matches!(
            try_to_lock(&[], None),
            Err(Error::Missing("its container"))
        ));
    }

    #[test]
    fn what_a_test_leaves_out_is_written_down_as_missing() {
        let facts = try_to_lock(&[], Some(LockPart::Walls)).unwrap();
        let walls = crate::walls(&facts);
        assert!(!walls.file_system && !walls.network, "{facts:?}");
    }

    #[test]
    fn a_question_that_was_not_answered_is_not_reported_as_a_yes() {
        let bit = WindowsFacts::SAID_LESS_PRIVILEGED;
        assert_eq!(said_less_privileged(Some(true)), bit);
        assert_eq!(said_less_privileged(None), 0);
        assert_eq!(said_less_privileged(Some(false)), 0);
    }

    /// This thread has no other token, so there is only the rest to do.
    #[test]
    fn giving_up_a_token_twice_is_no_error() {
        give_up_start_token().unwrap();
        give_up_start_token().unwrap();
    }

    #[test]
    fn a_folder_is_refused() {
        let folder = GrantedFolder {
            handle: some_handle(),
            path: r"C:\Windows".into(),
            access: DirAccess::ReadOnly,
        };
        assert!(matches!(
            try_to_lock(&[folder], None),
            Err(Error::Folders(1))
        ));
    }
}
