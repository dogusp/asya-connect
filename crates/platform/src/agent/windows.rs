//! Windows: named pipes. Every name but the configured one may be somebody else's, so the pipe's owner
//! is looked at before anything is sent, and the pipe is opened so that its server cannot act as us.

use std::ffi::OsString;
use std::io;
use std::os::windows::io::AsHandle as _;
use std::path::PathBuf;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;

use super::{AgentAddress, AgentError};
use crate::raw;

pub(super) type Stream = NamedPipeClient;

/// The agent of Windows' own OpenSSH; password managers take the same name over.
const OPENSSH: &str = r"\\.\pipe\openssh-ssh-agent";
/// How long to wait for a pipe that serves others at the moment.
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
    for place in places {
        match open(&place).await {
            Ok(Some(pipe)) => return Ok(pipe),
            Ok(None) => {}
            Err(error) => return Err(error),
        }
    }
    Err(AgentError::NotRunning)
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
fn is_pipe(path: &std::path::Path) -> bool {
    path.to_str().is_some_and(|path| {
        let path = path.replace('/', r"\").to_ascii_lowercase();
        path.strip_prefix(r"\\.\pipe\")
            .is_some_and(|name| !name.is_empty())
    })
}

/// Opens a pipe; `None` when there is none of that name.
async fn open(place: &std::path::Path) -> Result<Option<NamedPipeClient>, AgentError> {
    let pipe = loop {
        match ClientOptions::new()
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(place)
        {
            Ok(pipe) => break pipe,
            Err(error) if is(&error, ERROR_FILE_NOT_FOUND) => return Ok(None),
            Err(error) if is(&error, ERROR_PIPE_BUSY) => tokio::time::sleep(BUSY).await,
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
    use std::path::Path;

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
        assert!(!is_pipe(Path::new(r"\\.\pipe\")));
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
}
