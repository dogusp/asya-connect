//! Linux and macOS: a socket. Who listens at its other end is asked before anything is sent: the user,
//! or root, as for the socket of systemd or of a forwarded agent. Where a user namespace hides root
//! (a Flatpak), root's agent looks like nobody's and is refused.

use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::PathBuf;

use tokio::net::UnixStream;

use super::{AgentAddress, AgentError};

pub(super) type Stream = UnixStream;

pub(super) async fn connect(
    which: &AgentAddress,
    variable: Option<OsString>,
) -> Result<UnixStream, AgentError> {
    let path = match which {
        AgentAddress::At(path) => path.clone(),
        AgentAddress::OfTheUser => variable
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or(AgentError::NotRunning)?,
    };
    if !path.is_absolute() {
        return Err(AgentError::BadAddress);
    }
    let stream = UnixStream::connect(&path)
        .await
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound | ErrorKind::ConnectionRefused => AgentError::NotRunning,
            _ => AgentError::Io(error),
        })?;
    let peer = stream.peer_cred().map_err(AgentError::Io)?.uid();
    if is_trusted(peer, rustix::process::geteuid().as_raw()) {
        Ok(stream)
    } else {
        Err(AgentError::NotTrusted)
    }
}

/// Whether the program of this user may be our user's agent. Root can read every key anyway.
fn is_trusted(peer: u32, user: u32) -> bool {
    peer == user || peer == 0
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UnixListener;

    use super::super::connect;
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn an_agent_is_found_by_its_name_or_by_the_variable() -> TestResult {
        let folder = tempfile::tempdir()?;
        let path = folder.path().join("agent");
        let listener = UnixListener::bind(&path)?;
        for (which, variable) in [
            (AgentAddress::At(path.clone()), None),
            (AgentAddress::OfTheUser, Some(path.clone().into_os_string())),
        ] {
            let mut stream = connect(&which, variable).await?;
            let (mut agent, _) = listener.accept().await?;
            stream.write_all(b"ask").await?;
            let mut asked = [0; 3];
            agent.read_exact(&mut asked).await?;
            assert_eq!(&asked, b"ask");
            agent.write_all(b"yes").await?;
            stream.read_exact(&mut asked).await?;
            assert_eq!(&asked, b"yes");
        }
        Ok(())
    }

    #[test]
    fn only_the_user_and_root_are_trusted() {
        assert!(is_trusted(1000, 1000));
        assert!(is_trusted(0, 1000));
        assert!(!is_trusted(1001, 1000));
        // Whom a user namespace does not know.
        assert!(!is_trusted(65534, 1000));
        assert!(!is_trusted(1000, 0));
    }

    #[tokio::test]
    async fn without_an_agent_the_reason_is_said() {
        let gone = PathBuf::from("/nonexistent/agent");
        for (which, variable) in [
            (AgentAddress::OfTheUser, None),
            (AgentAddress::OfTheUser, Some(OsString::new())),
            (AgentAddress::At(gone), None),
        ] {
            let result = connect(&which, variable).await;
            assert!(matches!(result, Err(AgentError::NotRunning)), "{which:?}");
        }
        let relative = connect(&AgentAddress::At("agent".into()), None).await;
        assert!(matches!(relative, Err(AgentError::BadAddress)));
    }
}
