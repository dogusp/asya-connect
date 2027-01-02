//! What is made once for all workers (docs/PORT.md 3.2): the container and the two tokens.
//!
//! - The **process token** is allowed nothing: every group and the user count only where something
//!   is denied, and an access must be allowed to nobody (`S-1-0-0`) as well, which no list does.
//! - With it no program can load its libraries. So the worker's first thread acts with the **start
//!   token**, the user's own rights in the container, until the worker gives it up in
//!   [`lock`](crate::lock). Chromium does the same (`docs/design/sandbox.md`).

use std::io;
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::path::Path;

use super::command_line::command_line;
use super::parts::Parts;
use super::program::w1_runs;
use super::raw::{self, Asked, Descriptor, Environment, Sid, Start, Wide};
use crate::{LockPart, SpawnError};

/// The container's name, which its SID is derived from. The uninstaller removes it with
/// `DeleteAppContainerProfile`.
pub(crate) const CONTAINER: &str = "io.github.dogusp.AsyaConnect.worker";
/// What Windows shows where it lists containers.
const TITLE: &str = "Asya Connect, workers";

/// The container and the tokens, and the texts that are the same for every worker.
#[derive(Debug)]
pub(crate) struct Made {
    /// The container's SID, known even if a test starts a worker outside of it.
    pub(crate) container: Sid,
    /// `None` only if a test left it out; then there is no start token either.
    pub(crate) tokens: Option<Tokens>,
    pub(crate) program: Wide,
    pub(crate) folder: Wide,
    pub(crate) environment: Environment,
    /// Who may open a worker's process, and its first thread, as SDDL.
    process_access: String,
    thread_access: String,
}

/// The two tokens.
#[derive(Debug)]
pub(crate) struct Tokens {
    pub(crate) process: OwnedHandle,
    pub(crate) start: OwnedHandle,
}

impl Made {
    /// Makes them for the program at `real`, which is the open `file`. Blocks: it starts a process,
    /// which never runs.
    pub(crate) fn new(real: &Path, file: &OwnedHandle, parts: Parts) -> Result<Self, SpawnError> {
        let prepare = |what| move |source| SpawnError::Prepare { what, source };
        let container = open_container().map_err(prepare("the workers' container"))?;
        let user = raw::user(Asked::Own)
            .and_then(|user| user.text())
            .map_err(prepare("finding out who the user is"))?;
        let system = raw::system_folder().map_err(prepare("finding the system's folder"))?;
        let mut made = Self {
            container,
            tokens: None,
            program: wide_path(real).map_err(|_| SpawnError::NulByte {
                what: "the program path",
            })?,
            folder: wide_path(&system).map_err(prepare("the worker's folder"))?,
            environment: environment(&system).map_err(prepare("the worker's environment"))?,
            process_access: process_access(&user),
            thread_access: thread_access(&user),
        };
        if parts.has(LockPart::Token) {
            let own = raw::own_token().map_err(prepare("opening our own token"))?;
            made.tokens = Some(Tokens {
                process: w1_process_token(&own, &user).map_err(prepare("the process token"))?,
                start: made.w1_start_token(&own, &user, real, file, parts)?,
            });
        }
        Ok(made)
    }

    /// Who may open a worker's process.
    pub(crate) fn process_access(&self) -> io::Result<Descriptor> {
        Descriptor::parse(&self.process_access)
    }

    /// Who may open a worker's first thread.
    pub(crate) fn thread_access(&self) -> io::Result<Descriptor> {
        Descriptor::parse(&self.thread_access)
    }

    /// The token of a process in the container that has all the rights the user has there.
    ///
    /// It is restricted as well, to everything the user is: Windows silently takes the power out
    /// of an unrestricted token when a thread of a restricted process gets it (so Chromium's
    /// `sandbox_policy_base.cc` and `restricted_token_utils.cc`).
    ///
    /// **Rests on W1**: that the documented way to such a token works, which is to start the
    /// worker's program suspended, copy its token, and end it before it has run.
    fn w1_start_token(
        &self,
        own: &OwnedHandle,
        user: &str,
        real: &Path,
        file: &OwnedHandle,
        parts: Parts,
    ) -> Result<OwnedHandle, SpawnError> {
        let failed = |source| SpawnError::Prepare {
            what: "the start token",
            source,
        };
        // It ends with this function, also if we end in the middle of it.
        let job = raw::create_job().map_err(failed)?;
        let donor = self
            .w1_donor(own, user, real, parts, &job)
            .map_err(failed)?;
        // A token taken from another program's process would be that program's choice.
        w1_runs(donor.as_handle(), file)?;
        let copy = raw::start_copy(&donor).map_err(failed);
        raw::end_job(&job, 0).map_err(failed)?;
        copy
    }

    /// The process that the start token is taken from, suspended.
    fn w1_donor(
        &self,
        own: &OwnedHandle,
        user: &str,
        real: &Path,
        parts: Parts,
        job: &OwnedHandle,
    ) -> io::Result<OwnedHandle> {
        let (mut all, logon) = raw::logon_groups(Asked::Opened(own))?;
        all.extend(logon);
        all.push(raw::user(Asked::Opened(own))?);
        let token = raw::restricted_token(own, &[], &all)?;
        raw::set_default_access(&token, &w1_default_access(user)?)?;
        let donor = raw::start(Start {
            token: Some(&token),
            program: &self.program,
            line: Wide::new(command_line(real.as_os_str(), &[]))?,
            folder: &self.folder,
            environment: &self.environment,
            container: parts.has(LockPart::Container).then_some(&self.container),
            inherits: None,
            job,
            no_children: true,
            mitigations: [0, 0],
            process_access: &self.process_access()?,
            thread_access: &self.thread_access()?,
        })?;
        Ok(donor.process)
    }
}

/// The container of all workers, made if this user has none yet. What keeps workers apart is the
/// token and each process's own access list, not the container.
pub(crate) fn open_container() -> io::Result<Sid> {
    raw::container_sid(&Wide::text(CONTAINER)?, &Wide::text(TITLE)?)
}

/// The token that is allowed nothing.
///
/// **Rests on W1**: that a worker can do its work with it.
pub(crate) fn w1_process_token(own: &OwnedHandle, user: &str) -> io::Result<OwnedHandle> {
    let (mut deny, _) = raw::logon_groups(Asked::Opened(own))?;
    deny.push(raw::user(Asked::Opened(own))?);
    let token = raw::restricted_token(own, &deny, &[Sid::nobody()?])?;
    raw::set_default_access(&token, &w1_default_access(user)?)?;
    Ok(token)
}

/// Who may open what a worker makes without saying who may: its later threads above all. Without
/// this the user's other programs could, and set a thread's registers, which the access list of the
/// first thread is there to prevent. The same rule as Chromium's for its isolated processes
/// (`restricted_token.cc`): the system everything, the user what it takes to wait, the owner no
/// more than to look at the list.
///
/// **Rests on W1**: that a process loads and runs with it.
fn w1_default_access(user: &str) -> io::Result<Descriptor> {
    Descriptor::parse(&format!("D:(A;;GA;;;SY)(A;;GX;;;{user})(A;;RC;;;OW)"))
}

/// The user's other programs may wait for a worker, look who it is and end it, and no more: not
/// read its memory, nor take its handles. `SYNCHRONIZE`, `PROCESS_QUERY_LIMITED_INFORMATION` and
/// `PROCESS_TERMINATE`. Without the line for the owner (`OW`), who is the user, they could give
/// themselves the rest. The handles the main process starts a worker with have every right.
fn process_access(user: &str) -> String {
    format!("D:P(A;;0x101001;;;{user})(A;;RC;;;OW)")
}

/// The same for its first thread: `SYNCHRONIZE` and `THREAD_QUERY_LIMITED_INFORMATION`.
fn thread_access(user: &str) -> String {
    format!("D:P(A;;0x100800;;;{user})(A;;RC;;;OW)")
}

/// Two variables that Windows' own libraries look for, and nothing else: most of the others hold
/// the user's name.
fn environment(system: &Path) -> io::Result<Environment> {
    let windows = system
        .parent()
        .ok_or_else(|| io::Error::other("the system's folder has none above it"))?;
    let entry = |name: &str, folder: &Path| {
        let mut entry = std::ffi::OsString::from(name);
        entry.push(folder);
        wide_path(Path::new(&entry))
    };
    Ok(Environment::new(&[
        entry("LOCALAPPDATA=", &windows.join("Temp"))?,
        entry("SystemRoot=", windows)?,
    ]))
}

fn wide_path(path: &Path) -> io::Result<Wide> {
    use std::os::windows::ffi::OsStrExt;
    Wide::new(path.as_os_str().encode_wide())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> String {
        raw::user(Asked::Own).unwrap().text().unwrap()
    }

    #[test]
    fn the_access_lists_are_ones_that_windows_reads() {
        let user = user();
        Descriptor::parse(&process_access(&user)).unwrap();
        Descriptor::parse(&thread_access(&user)).unwrap();
        w1_default_access(&user).unwrap();
    }

    #[test]
    fn the_process_token_is_restricted_to_nobody() {
        let own = raw::own_token().unwrap();
        let token = w1_process_token(&own, &user()).unwrap();
        assert_eq!(
            raw::restricting(Asked::Opened(&token)).unwrap(),
            [Sid::nobody().unwrap()]
        );
    }

    #[test]
    fn the_environment_has_nothing_of_the_user() {
        let made = environment(Path::new(r"C:\Windows\System32")).unwrap();
        let expected = Environment::new(&[
            Wide::text(r"LOCALAPPDATA=C:\Windows\Temp").unwrap(),
            Wide::text(r"SystemRoot=C:\Windows").unwrap(),
        ]);
        assert_eq!(format!("{made:?}"), format!("{expected:?}"));
    }
}
