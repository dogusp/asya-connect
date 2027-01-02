//! Windows: a program in a job, which ends with the job's last handle.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::OwnedHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::thread;

use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::watch;
use windows_sys::Win32::Foundation::ERROR_CANT_ACCESS_FILE;

use super::{ProgramExit, ProgramName, ProxyCommand, ProxyCommandError};
use crate::raw::{self, Direction, OtherEnd, process};

/// Outside quotes a backslash only divides folders.
pub(super) const BACKSLASH_ESCAPES: bool = false;

/// What an option begins with.
pub(super) const OPTION_SIGNS: &[char] = &['-', '/'];

const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;
const SPACE: u16 = b' ' as u16;

/// The full path of a program.
pub(super) fn find(word: &str, path: Option<&OsStr>) -> Result<PathBuf, ProxyCommandError> {
    let program = || ProgramName(word.to_owned());
    // Windows leaves these out of a name's end.
    let name = word.trim_end_matches(['.', ' ']);
    let with_ending = match ending(Path::new(name)).as_deref() {
        Some("bat" | "cmd") => return Err(ProxyCommandError::BatchFile { program: program() }),
        Some("exe" | "com") => name.to_owned(),
        _ => format!("{name}.exe"),
    };
    let not_found = ProxyCommandError::NotFound {
        program: program(),
        in_flatpak: false,
    };
    if name.contains(['\\', '/', ':']) {
        let file = PathBuf::from(with_ending);
        if !is_full(&file) {
            return Err(ProxyCommandError::NotAFullPath { program: program() });
        }
        return match look(&file) {
            Found::Program => Ok(file),
            Found::Batch => Err(ProxyCommandError::BatchFile { program: program() }),
            Found::Other => Err(ProxyCommandError::NotAProgram { program: program() }),
            Found::Nothing => Err(not_found),
        };
    }
    let mut is_batch = false;
    for folder in path.into_iter().flat_map(std::env::split_paths) {
        if !is_full(&folder) {
            continue;
        }
        let file = folder.join(&with_ending);
        match look(&file) {
            Found::Program => return Ok(file),
            Found::Batch => is_batch = true,
            Found::Other | Found::Nothing => {}
        }
        // Only to say why it does not run.
        is_batch |= ["bat", "cmd"]
            .iter()
            .any(|ending| folder.join(format!("{name}.{ending}")).is_file());
    }
    Err(if is_batch {
        ProxyCommandError::BatchFile { program: program() }
    } else {
        not_found
    })
}

/// A file's ending in small letters.
fn ending(file: &Path) -> Option<String> {
    Some(file.extension()?.to_str()?.to_ascii_lowercase())
}

/// A path on a drive or a share that depends on no current folder, without a stream (`x.txt:y.exe`) and
/// without the prefixes (`\\?\`, `\\.\`) that switch off how names are read or lead to devices.
fn is_full(path: &Path) -> bool {
    let mut parts = path.components();
    matches!(
        parts.next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::UNC(..))
    ) && path.has_root()
        && parts.all(|part| {
            !part
                .as_os_str()
                .encode_wide()
                .any(|unit| unit == u16::from(b':'))
        })
}

enum Found {
    Program,
    Batch,
    Other,
    Nothing,
}

/// What a path leads to, by the name that the file really has: a link and a short name (`PROXY~1.EXE`) may
/// lead to a batch file.
fn look(file: &Path) -> Found {
    let real = match file.canonicalize() {
        Ok(real) => real,
        // A program of the Store: an entry that only starting it follows, and never a batch file.
        Err(error)
            if error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_CANT_ACCESS_FILE) =>
        {
            return Found::Program;
        }
        Err(_) => return Found::Nothing,
    };
    if !real.is_file() {
        return Found::Other;
    }
    match ending(&real).as_deref() {
        Some("exe" | "com") => Found::Program,
        Some("bat" | "cmd") => Found::Batch,
        _ => Found::Other,
    }
}

/// A program that runs, and this process's ends of its pipes.
pub(super) struct Started {
    pub(super) input: NamedPipeServer,
    pub(super) output: NamedPipeServer,
    pub(super) errors: NamedPipeServer,
    pub(super) program: Program,
    pub(super) exit: watch::Receiver<Option<ProgramExit>>,
}

/// The job that a program and all it starts are in. Dropping it ends whoever is left in it, and so does the
/// end of this process.
pub(super) struct Program(OwnedHandle);

impl Program {
    /// Ends the job. Nothing here could be asked first: a program without a window or a console hears
    /// nothing. Whether it takes time for that.
    pub(super) fn ask_to_end(&self) -> bool {
        // Dropping the job does the same.
        let _ = process::end_job(&self.0);
        false
    }
}

pub(super) fn start(
    command: &ProxyCommand,
    environment: &[(OsString, OsString)],
    home: &Path,
) -> io::Result<Started> {
    let (input, its_input) = raw::pipe(Direction::Down, OtherEnd::Program)?;
    let (output, its_output) = raw::pipe(Direction::Up, OtherEnd::Program)?;
    let (errors, its_errors) = raw::pipe(Direction::Up, OtherEnd::Program)?;
    // Before the program runs, so that nothing has to be undone if this fails.
    let input = raw::register(input)?;
    let output = raw::register(output)?;
    let errors = raw::register(errors)?;
    let program = Program(process::job()?);
    let process = process::start(
        &command.program,
        command_line(command.program.as_os_str(), &command.arguments),
        &block(environment),
        home,
        &program.0,
        [its_input, its_output, its_errors],
    )?;
    let (say, exit) = watch::channel(None);
    // If there is no thread, `program` is dropped with the error, and ends what was started.
    thread::Builder::new()
        .name("connect-proxy".to_owned())
        .spawn(move || {
            let exit = process::wait(&process).map_or(ProgramExit::Unknown, |code| {
                ProgramExit::Code(code.cast_signed())
            });
            // Fails if nobody wants to know any more.
            let _ = say.send(Some(exit));
        })?;
    Ok(Started {
        input,
        output,
        errors,
        program,
        exit,
    })
}

/// The variables as `NAME=value`, in the order that Windows wants: by name, without telling capitals apart.
fn block(environment: &[(OsString, OsString)]) -> Vec<Vec<u16>> {
    let mut sorted: Vec<_> = environment.iter().collect();
    sorted.sort_by_cached_key(|(name, _)| name.to_string_lossy().to_uppercase());
    sorted
        .into_iter()
        .map(|(name, value)| {
            let mut entry: Vec<u16> = name.encode_wide().collect();
            entry.push(u16::from(b'='));
            entry.extend(value.encode_wide());
            entry
        })
        .collect()
}

/// The one text that Windows hands a program as its arguments, written so that Microsoft's rules (which the
/// C runtime follows) read the same arguments out of it.
fn command_line(program: &OsStr, arguments: &[OsString]) -> Vec<u16> {
    // The name is read without escapes. A path cannot hold a quote.
    let mut line = vec![QUOTE];
    line.extend(program.encode_wide());
    line.push(QUOTE);
    for argument in arguments {
        line.push(SPACE);
        quote(argument, &mut line);
    }
    line
}

/// Backslashes count only before a quote: there each is doubled, and the quote gets one more.
fn quote(argument: &OsStr, line: &mut Vec<u16>) {
    line.push(QUOTE);
    let mut backslashes = 0;
    for unit in argument.encode_wide() {
        if unit == QUOTE {
            line.extend(std::iter::repeat_n(BACKSLASH, backslashes + 1));
        }
        backslashes = if unit == BACKSLASH {
            backslashes + 1
        } else {
            0
        };
        line.push(unit);
    }
    line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
    line.push(QUOTE);
}

#[cfg(test)]
mod tests {
    use std::fs;

    use proptest::prelude::*;

    use super::*;

    fn found_in(folder: &Path, word: &str) -> Result<PathBuf, ProxyCommandError> {
        find(word, Some(folder.as_os_str()))
    }

    #[test]
    fn a_program_ends_in_exe_or_com_whatever_is_written() {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path();
        for name in [
            "proxy.exe",
            "old.com",
            "script.cmd",
            "both.exe",
            "both.bat",
            "x.y.exe",
        ] {
            fs::write(folder.join(name), "").unwrap();
        }
        for (word, name) in [
            ("proxy", "proxy.exe"),
            ("proxy.exe", "proxy.exe"),
            ("proxy.exe. .", "proxy.exe"),
            ("old.com", "old.com"),
            ("both", "both.exe"),
            ("x.y", "x.y.exe"),
        ] {
            assert_eq!(found_in(folder, word), Ok(folder.join(name)), "{word:?}");
            let full = folder.join(word);
            assert_eq!(
                find(full.to_str().unwrap(), None),
                Ok(folder.join(name)),
                "{word:?}"
            );
        }
        // CVE-2024-24576 and CVE-2024-43402.
        for word in [
            "script",
            "script.cmd",
            "script.CMD",
            "both.bat",
            "both.bat. ",
            "both.bat .",
        ] {
            assert!(
                matches!(
                    found_in(folder, word),
                    Err(ProxyCommandError::BatchFile { .. })
                ),
                "{word:?}"
            );
        }
        assert!(matches!(
            found_in(folder, "nothing"),
            Err(ProxyCommandError::NotFound { .. })
        ));
    }

    /// Making a link takes a right that not every account has.
    #[test]
    #[allow(clippy::print_stderr, reason = "a test that cannot run says so")]
    fn a_link_to_a_batch_file_is_one() {
        let root = tempfile::tempdir().unwrap();
        let batch = root.path().join("script.bat");
        fs::write(&batch, "").unwrap();
        let link = root.path().join("proxy.exe");
        if let Err(error) = std::os::windows::fs::symlink_file(&batch, &link) {
            eprintln!("not tested: no link can be made here: {error}");
            return;
        }
        assert!(matches!(
            find(link.to_str().unwrap(), None),
            Err(ProxyCommandError::BatchFile { .. })
        ));
    }

    #[test]
    fn only_a_full_path_of_a_drive_or_a_share_is_one() {
        for full in [
            r"C:\tools\proxy.exe",
            "C:/tools/proxy.exe",
            r"\\files\tools\proxy.exe",
        ] {
            assert!(is_full(Path::new(full)), "{full}");
        }
        for other in [
            r"tools\proxy.exe",
            r".\proxy.exe",
            r"\tools\proxy.exe",
            "C:proxy.exe",
            r"C:\tools\text.txt:proxy.exe",
            r"\\?\C:\tools\proxy.exe",
            r"\\.\C:\tools\proxy.exe",
            r"\\.\pipe\proxy.exe",
        ] {
            assert!(!is_full(Path::new(other)), "{other}");
            assert!(
                matches!(
                    find(other, None),
                    Err(ProxyCommandError::NotAFullPath { .. })
                ),
                "{other}"
            );
        }
    }

    #[test]
    fn variables_are_sorted_without_their_capitals() {
        let of = |name: &str| (OsString::from(name), OsString::from("1"));
        let entries: Vec<_> = block(&[of("path"), of("Alpha"), of("PATHEXT"), of("beta")])
            .iter()
            .map(|entry| String::from_utf16(entry).unwrap())
            .collect();
        assert_eq!(entries, ["Alpha=1", "beta=1", "path=1", "PATHEXT=1"]);
    }

    fn returns(arguments: &[OsString]) {
        let program = OsStr::new(r"C:\Program Files\tools\proxy.exe");
        let mut expected = vec![program.to_owned()];
        expected.extend_from_slice(arguments);
        let line = command_line(program, arguments);
        assert_eq!(process::arguments_in(line), expected);
    }

    #[test]
    fn known_hard_arguments_come_back() {
        let hard = [
            "", " ", "\t", "\"", "\\", "\\\\", "\\\"", "a\\", "a b\\", "a\\\\\"b", "\"\"", "&calc",
        ];
        returns(&hard.map(OsString::from));
    }

    proptest! {
        #[test]
        fn all_arguments_come_back(arguments in prop::collection::vec("[ -~\u{80}-\u{2ff}]{0,20}", 0..6)) {
            returns(&arguments.into_iter().map(OsString::from).collect::<Vec<_>>());
        }
    }
}
