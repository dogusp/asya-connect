//! Windows: named pipes. Every name but the configured one may be somebody else's, so the pipe's owner
//! is looked at before anything is sent, and the pipe is opened so that its server cannot act as us.

use std::ffi::OsString;
use std::io;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::time::Instant;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;

use super::{AgentAddress, AgentError};
use crate::raw;

pub(super) type Stream = NamedPipeClient;

/// The agent of Windows' own OpenSSH; password managers take the same name over.
const OPENSSH: &str = r"\\.\pipe\openssh-ssh-agent";
/// How long to wait for a pipe that serves others at the moment. Three places fit into the limit of
/// [`super::connect`], so one that is always busy does not keep the next from being tried.
const BUSY_LIMIT: Duration = Duration::from_millis(1500);
/// How long until it is tried again.
const BUSY: Duration = Duration::from_millis(50);

pub(super) async fn connect(
    which: &AgentAddress,
    variable: Option<OsString>,
) -> Result<NamedPipeClient, AgentError> {
    let pageant = match which {
        AgentAddress::At(_) => None,
        // Without it there is one place fewer to look.
        AgentAddress::OfTheUser => w6_pageant_pipe().ok(),
    };
    let places = places(which, variable, pageant).ok_or(AgentError::BadAddress)?;
    first(&places, BUSY_LIMIT).await
}

/// The first place where an agent is that may be talked to. One that may not, or does not answer, does
/// not keep the others from being tried; if there is none at all, its error is the answer.
async fn first(places: &[PathBuf], busy: Duration) -> Result<NamedPipeClient, AgentError> {
    let mut failed = None;
    for place in places {
        match open(place, busy).await {
            Ok(Some(pipe)) => return Ok(pipe),
            Ok(None) => {}
            Err(error) => {
                failed.get_or_insert(error);
            }
        }
    }
    Err(failed.unwrap_or(AgentError::NotRunning))
}

/// Where to look, in this order. `None` when the configured place is no pipe.
fn places(
    which: &AgentAddress,
    variable: Option<OsString>,
    pageant: Option<PathBuf>,
) -> Option<Vec<PathBuf>> {
    match which {
        AgentAddress::At(path) => is_pipe(path).then(|| vec![path.clone()]),
        AgentAddress::OfTheUser => Some(
            variable
                .map(PathBuf::from)
                // Programs of Cygwin and Git set it to a socket of their own kind.
                .filter(|path| is_pipe(path))
                .into_iter()
                .chain([PathBuf::from(OPENSSH)])
                .chain(pageant)
                .collect(),
        ),
    }
}

/// Whether a path names a pipe of this computer. OpenSSH's own files write it with `/` too.
///
/// Windows works out `.` and `..` in such a path before it opens it, so `\\.\pipe\..\UNC\host\pipe\x`
/// is a pipe of another computer: Windows would sign in there as the user, and who owns the pipe would
/// be that computer's word. So no part may be one of these, or empty, or anything that Windows could
/// shorten to one (it takes dots and spaces off the end).
fn is_pipe(path: &Path) -> bool {
    let Some(path) = path.to_str() else {
        return false;
    };
    let mut parts = path.split(['\\', '/']);
    let prefix = [parts.next(), parts.next(), parts.next()] == [Some(""), Some(""), Some(".")]
        && parts
            .next()
            .is_some_and(|part| part.eq_ignore_ascii_case("pipe"));
    let mut named = false;
    prefix
        && parts.all(|part| {
            named = true;
            !part.trim_matches(['.', ' ']).is_empty()
        })
        && named
}

/// Opens a pipe; `None` when there is none of that name. Waits at most `busy` for one that serves
/// others.
async fn open(place: &Path, busy: Duration) -> Result<Option<NamedPipeClient>, AgentError> {
    let by = Instant::now() + busy;
    let pipe = loop {
        match ClientOptions::new()
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(place)
        {
            Ok(pipe) => break pipe,
            Err(error) if is(&error, ERROR_FILE_NOT_FOUND) => return Ok(None),
            Err(error) if is(&error, ERROR_PIPE_BUSY) => {
                if Instant::now() + BUSY > by {
                    return Err(AgentError::TimedOut);
                }
                tokio::time::sleep(BUSY).await;
            }
            Err(error) => return Err(AgentError::Io(error)),
        }
    };
    let owner = raw::pipe_owner(pipe.as_handle()).map_err(AgentError::Io)?;
    let user = raw::own_user().map_err(AgentError::Io)?;
    if w6_is_trusted(&owner, &user) {
        Ok(Some(pipe))
    } else {
        Err(AgentError::NotTrusted)
    }
}

fn is(error: &io::Error, code: u32) -> bool {
    error.raw_os_error() == Some(code.cast_signed())
}

/// Whether an agent's pipe may belong to this owner: the user, Windows itself (`S-1-5-18`), or the
/// administrators (`S-1-5-32-544`), who own what Windows and a program started "as administrator" make.
/// Nobody else can give a pipe these owners.
///
/// The owner of the pipe is asked and not the process behind it: a program of the user may not look at
/// a service's process, and OpenSSH's agent is one.
///
/// **Rests on W6**: that the three agents' pipes have these owners. Another one is refused.
fn w6_is_trusted(owner: &str, user: &str) -> bool {
    owner == user || owner == "S-1-5-18" || owner == "S-1-5-32-544"
}

/// The name of Pageant's pipe: `pageant.<user>.<hash>`, the hash being the SHA-256 over the length
/// (32 bits, the largest byte first) and the encrypted bytes of the text "Pageant" with the zero that
/// ends it, filled up with zeros to a whole block.
///
/// **Rests on W6**: this is PuTTY's own rule (`windows/utils/cryptoapi.c`, `agent_named_pipe_name.c`),
/// which it does not document. If a version does it in another way, its Pageant is not found.
fn w6_pageant_pipe() -> io::Result<PathBuf> {
    let text = b"Pageant\0";
    let mut block = vec![0_u8; text.len().next_multiple_of(raw::PROTECTED_BLOCK)];
    for (to, from) in block.iter_mut().zip(text) {
        *to = *from;
    }
    raw::protect_memory(&mut block)?;
    Ok(pageant_name(&raw::own_user_name()?, &block))
}

fn pageant_name(user: &str, encrypted: &[u8]) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update((encrypted.len() as u32).to_be_bytes());
    hasher.update(encrypted);
    let hash: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    PathBuf::from(format!(r"\\.\pipe\pageant.{user}.{hash}"))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::super::connect;
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn places_are_tried_in_their_order() {
        let user = AgentAddress::OfTheUser;
        let pageant = Some(PathBuf::from(r"\\.\pipe\pageant.user.00"));
        let found = places(&user, Some(r"\\.\pipe\mine".into()), pageant.clone());
        let expected = [r"\\.\pipe\mine", OPENSSH, r"\\.\pipe\pageant.user.00"];
        assert_eq!(found, Some(expected.map(PathBuf::from).to_vec()));
        // A socket of Git's is passed over.
        let found = places(&user, Some("/tmp/ssh-x/agent.1".into()), None);
        assert_eq!(found, Some(vec![PathBuf::from(OPENSSH)]));
        // A configured one is the only one, and must be a pipe.
        let at = |path: &str| places(&AgentAddress::At(path.into()), None, pageant.clone());
        assert_eq!(at("//./pipe/x"), Some(vec![PathBuf::from("//./pipe/x")]));
        assert_eq!(at(r"C:\agent"), None);
        assert_eq!(at(r"\\server\pipe\x"), None);
    }

    #[test]
    fn a_pipe_of_another_computer_is_no_place() {
        for pipe in [
            r"\\.\pipe\x",
            "//./pipe/x",
            r"\\.\PIPE\openssh-ssh-agent",
            r"\\.\pipe\folder\x",
            r"\\.\pipe\.hidden..x",
        ] {
            assert!(is_pipe(Path::new(pipe)), "{pipe}");
        }
        for other in [
            r"\\.\pipe\..\UNC\host\pipe\x",
            "//./pipe/../UNC/host/pipe/x",
            r"\\.\pipe/..\UNC/host\pipe/x",
            r"\\.\pipe\x\..\..\UNC\host\pipe\x",
            r"\\.\pipe\.. \UNC\host\pipe\x",
            r"\\.\pipe\...\UNC\host\pipe\x",
            r"\\.\pipe\.\x",
            r"\\.\pipe\\x",
            r"\\.\pipe\x\",
            r"\\.\pipe\x\..",
            r"\\.\pipe\",
            r"\\.\pipe",
            r"\\.\UNC\host\pipe\x",
            r"\\.\C:\agent",
            r"\\host\pipe\x",
            r"\\?\pipe\x",
            r"\.\pipe\x",
            "",
        ] {
            assert!(!is_pipe(Path::new(other)), "{other}");
            // Neither where a connection names it nor in the variable.
            let at = AgentAddress::At(other.into());
            assert_eq!(places(&at, None, None), None, "{other}");
            let found = places(&AgentAddress::OfTheUser, Some(other.into()), None);
            assert_eq!(found, Some(vec![PathBuf::from(OPENSSH)]), "{other}");
        }
    }

    #[test]
    fn only_the_user_and_the_system_are_trusted() {
        let user = "S-1-5-21-1-2-3-1001";
        for owner in [user, "S-1-5-18", "S-1-5-32-544"] {
            assert!(w6_is_trusted(owner, user), "{owner}");
        }
        for owner in ["S-1-5-21-1-2-3-1002", "S-1-1-0", "S-1-5-32-545", ""] {
            assert!(!w6_is_trusted(owner, user), "{owner}");
        }
    }

    #[test]
    fn pageants_name_has_the_hash_of_length_and_bytes() {
        // SHA-256 of 00 00 00 00.
        assert_eq!(
            pageant_name("user", &[]),
            Path::new(
                r"\\.\pipe\pageant.user.df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119"
            )
        );
    }

    #[tokio::test]
    async fn an_agent_of_the_users_is_reached() -> TestResult {
        let name = format!(r"\\.\pipe\asya-connect-test-agent-{}", std::process::id());
        let mut agent = raw::user_pipe(&name, &raw::own_user()?, true)?;
        let mut stream = connect(&AgentAddress::At(name.into()), None).await?;
        agent.connect().await?;
        stream.write_all(b"ask").await?;
        let mut asked = [0; 3];
        agent.read_exact(&mut asked).await?;
        assert_eq!(&asked, b"ask");
        Ok(())
    }

    #[tokio::test]
    async fn a_place_that_fails_does_not_keep_the_next_from_being_tried() -> TestResult {
        let name = |which: &str| {
            PathBuf::from(format!(
                r"\\.\pipe\asya-connect-test-agent-{}-{which}",
                std::process::id()
            ))
        };
        let user = raw::own_user()?;
        let pipe = |path: &Path| raw::user_pipe(&path.to_string_lossy(), &user, true);
        let (busy, good) = (name("busy"), name("good"));
        // Its only end is taken, and stays so.
        let _server = pipe(&busy)?;
        let _taken = ClientOptions::new().open(&busy)?;
        let short = Duration::from_millis(120);

        let alone = first(&[busy.clone(), good.clone()], short).await;
        assert!(matches!(alone, Err(AgentError::TimedOut)), "{alone:?}");
        let _agent = pipe(&good)?;
        assert!(first(&[busy, good.clone()], short).await.is_ok());
        let none = first(&[name("none")], short).await;
        assert!(matches!(none, Err(AgentError::NotRunning)), "{none:?}");
        Ok(())
    }
}
