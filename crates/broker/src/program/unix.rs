//! Linux and macOS: a program in a process group of its own, which is ended as a whole.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;

use rustix::fs::{Access, access};
use rustix::io::Errno;
use rustix::process::{
    Pid, Signal, WaitId, WaitIdOptions, WaitOptions, kill_process_group, waitid, waitpid,
};
use tokio::net::unix::pipe::{Receiver, Sender};
use tokio::sync::watch;

use super::{ProgramExit, ProgramName, ProxyCommand, ProxyCommandError};
use crate::raw::process;

/// A backslash outside quotes takes the next sign's meaning away.
pub(super) const BACKSLASH_ESCAPES: bool = true;

/// What an option begins with.
pub(super) const OPTION_SIGNS: &[char] = &['-'];

/// The full path of a program.
pub(super) fn find(word: &str, path: Option<&OsStr>) -> Result<PathBuf, ProxyCommandError> {
    let program = || ProgramName(word.to_owned());
    let not_found = || ProxyCommandError::NotFound {
        program: program(),
        in_flatpak: Path::new("/.flatpak-info").exists(),
    };
    if word.contains('/') {
        let file = PathBuf::from(word);
        return if !file.is_absolute() {
            Err(ProxyCommandError::NotAFullPath { program: program() })
        } else if can_run(&file) {
            Ok(file)
        } else if file.exists() {
            Err(ProxyCommandError::NotAProgram { program: program() })
        } else {
            Err(not_found())
        };
    }
    path.into_iter()
        .flat_map(std::env::split_paths)
        // An empty entry and a relative one mean the current folder.
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join(word))
        .find(|file| can_run(file))
        .ok_or_else(not_found)
}

fn can_run(file: &Path) -> bool {
    file.is_file() && access(file, Access::EXEC_OK).is_ok()
}

/// A program that runs, and this process's ends of its pipes.
pub(super) struct Started {
    pub(super) input: Sender,
    pub(super) output: Receiver,
    pub(super) errors: Receiver,
    pub(super) program: Program,
    pub(super) exit: watch::Receiver<Option<ProgramExit>>,
}

/// The process group of a program. Dropping it ends whoever is left in it.
pub(super) struct Program {
    /// The group has its number. While this value lives the leader is not collected, so that the number can
    /// become nobody else's.
    leader: Pid,
    /// Its end lets the thread collect the leader. Dropped after the group was ended.
    _uncollected: mpsc::Sender<()>,
}

impl Program {
    /// Asks the group to end. Whether it takes time for that.
    pub(super) fn ask_to_end(&self) -> bool {
        self.signal(Signal::TERM);
        true
    }

    /// An error means that nobody is left.
    fn signal(&self, signal: Signal) {
        let _ = kill_process_group(self.leader, signal);
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        self.signal(Signal::KILL);
    }
}

pub(super) fn start(
    command: &ProxyCommand,
    environment: &[(OsString, OsString)],
    home: &Path,
) -> io::Result<Started> {
    let (its_input, input) = io::pipe()?;
    let (output, its_output) = io::pipe()?;
    let (errors, its_errors) = io::pipe()?;
    // Before the program runs, so that nothing has to be undone if this fails. Each sets its own end to
    // not wait; the program's end is another one and does wait.
    let input = Sender::from_owned_fd(OwnedFd::from(input))?;
    let output = Receiver::from_owned_fd(OwnedFd::from(output))?;
    let errors = Receiver::from_owned_fd(OwnedFd::from(errors))?;
    let leader = process::start(
        &command.program,
        &command.arguments,
        environment,
        home,
        [its_input.into(), its_output.into(), its_errors.into()],
    )?;
    let (say, exit) = watch::channel(None);
    let (uncollected, collect) = mpsc::channel();
    let program = Program {
        leader,
        _uncollected: uncollected,
    };
    let watcher = thread::Builder::new()
        .name("connect-proxy".to_owned())
        .spawn(move || {
            // Fails if nobody wants to know any more.
            let _ = say.send(Some(wait(leader)));
            // Ends with an error when `Program` is dropped: nothing is ever sent.
            let _ = collect.recv();
            collect_it(leader);
        });
    if let Err(error) = watcher {
        drop(program);
        collect_it(leader);
        return Err(error);
    }
    Ok(Started {
        input,
        output,
        errors,
        program,
        exit,
    })
}

/// Waits for the end of a child and leaves it uncollected.
fn wait(leader: Pid) -> ProgramExit {
    loop {
        match waitid(
            WaitId::Pid(leader),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        ) {
            Err(Errno::INTR) => {}
            Ok(Some(status)) => {
                let code = status.exit_status().map(ProgramExit::Code);
                let signal = || status.terminating_signal().map(ProgramExit::Signal);
                return code.or_else(signal).unwrap_or(ProgramExit::Unknown);
            }
            Ok(None) | Err(_) => return ProgramExit::Unknown,
        }
    }
}

fn collect_it(leader: Pid) {
    while let Err(Errno::INTR) = waitpid(Some(leader), WaitOptions::empty()) {}
}

#[cfg(test)]
mod tests {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn file(at: &Path, mode: u32) {
        fs::write(at, "#!/bin/sh\n").unwrap();
        fs::set_permissions(at, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_name_is_found_in_the_first_folder_that_has_such_a_program() {
        let root = tempfile::tempdir().unwrap();
        let (one, two, three) = (
            root.path().join("one"),
            root.path().join("two"),
            root.path().join("three"),
        );
        for folder in [&one, &two, &three] {
            fs::create_dir(folder).unwrap();
        }
        // Neither a text nor a folder is a program.
        file(&one.join("proxy"), 0o600);
        fs::create_dir(one.join("other")).unwrap();
        file(&two.join("proxy"), 0o700);
        file(&three.join("proxy"), 0o700);
        file(&three.join("other"), 0o700);
        let path = std::env::join_paths([&one, &two, &three]).unwrap();
        assert_eq!(find("proxy", Some(&path)), Ok(two.join("proxy")));
        assert_eq!(find("other", Some(&path)), Ok(three.join("other")));
        assert!(matches!(
            find("nothing", Some(&path)),
            Err(ProxyCommandError::NotFound { .. })
        ));
        assert!(matches!(
            find("proxy", None),
            Err(ProxyCommandError::NotFound { .. })
        ));
    }

    /// The tests run in the crate's folder, where `tests` is a folder and `Cargo.toml` no program; so this
    /// makes one there through a relative entry of its own.
    #[test]
    fn the_current_folder_is_never_looked_in() {
        let here = std::env::current_dir().unwrap();
        let folder = tempfile::tempdir_in(&here).unwrap();
        file(&folder.path().join("proxy"), 0o700);
        let relative = folder.path().strip_prefix(&here).unwrap();
        assert!(relative.join("proxy").is_file());
        for path in [
            relative.as_os_str().to_owned(),
            OsString::from(""),
            OsString::from("."),
            OsString::from("::"),
        ] {
            assert!(matches!(
                find("proxy", Some(&path)),
                Err(ProxyCommandError::NotFound { .. })
            ));
        }
        let word = relative.join("proxy");
        assert!(matches!(
            find(word.to_str().unwrap(), None),
            Err(ProxyCommandError::NotAFullPath { .. })
        ));
        assert!(matches!(
            find("./proxy", None),
            Err(ProxyCommandError::NotAFullPath { .. })
        ));
    }

    #[test]
    fn a_path_must_be_a_program() {
        let root = tempfile::tempdir().unwrap();
        let program = root.path().join("proxy");
        file(&program, 0o700);
        let text = root.path().join("text");
        file(&text, 0o600);
        let of = |path: &Path| find(path.to_str().unwrap(), None);
        assert_eq!(of(&program), Ok(program.clone()));
        for no_program in [&text, root.path()] {
            assert!(matches!(
                of(no_program),
                Err(ProxyCommandError::NotAProgram { .. })
            ));
        }
        assert!(matches!(
            of(&root.path().join("nothing")),
            Err(ProxyCommandError::NotFound { .. })
        ));
    }
}
