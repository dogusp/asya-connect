//! The connection to the user's ssh-agent. The bytes on it are the agent protocol's, which
//! `asya-connect-credentials` speaks; here it is only found, and its owner looked at.
//!
//! | | Linux, macOS | Windows |
//! | --- | --- | --- |
//! | A connection names one (`IdentityAgent`) | that socket | that pipe, and no other |
//! | Otherwise | `SSH_AUTH_SOCK` | `SSH_AUTH_SOCK` if it names a pipe, then OpenSSH's agent, then Pageant |
//! | It must belong to | the user, or root | the user, or the system |
//!
//! If one of several places belongs to somebody else, is always busy or fails, the next is tried, and
//! the first error is the answer when none is left.
//!
//! An agent is asked to sign and never gives a key away, but it learns which keys and servers the user
//! has. A session gets this connection from the main process; it cannot open it itself.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg_attr(unix, path = "agent/unix.rs")]
#[cfg_attr(windows, path = "agent/windows.rs")]
mod sys;

/// How long reaching an agent may take. A pipe can be busy with others.
const LIMIT: Duration = Duration::from_secs(5);

/// Which agent. Its `Debug` hides the path, which can hold the user's name or the value of a variable.
#[derive(Clone, PartialEq, Eq, Default)]
pub enum AgentAddress {
    /// The one the user's system names.
    #[default]
    OfTheUser,
    /// The socket or pipe that the configuration names (`IdentityAgent`). Whoever reads the
    /// configuration has dealt with its special words: `none` is no agent, `SSH_AUTH_SOCK` is
    /// [`OfTheUser`](Self::OfTheUser), and `$NAME` and `~` are replaced.
    At(PathBuf),
}

impl std::fmt::Debug for AgentAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OfTheUser => "OfTheUser",
            Self::At(_) => "At(..)",
        })
    }
}

/// Why there is no agent.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AgentError {
    /// None runs, or nothing says where.
    #[error("no ssh-agent runs, or Asya Connect was not told where (SSH_AUTH_SOCK)")]
    NotRunning,
    /// The configuration names something that no agent can be at.
    #[error("the configured agent is not at a socket or pipe")]
    BadAddress,
    /// Another user's program has the agent's name. Nothing was sent.
    #[error("the ssh-agent belongs to another user of this computer; nothing was sent to it")]
    NotTrusted,
    /// It did not take the connection in time.
    #[error("the ssh-agent did not answer in time")]
    TimedOut,
    /// The system refused.
    #[error("the ssh-agent cannot be reached: {0}")]
    Io(#[source] io::Error),
}

/// A connection to an agent.
#[derive(Debug)]
pub struct AgentStream(sys::Stream);

impl AsyncRead for AgentStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buffer)
    }
}

impl AsyncWrite for AgentStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Connects to an agent; `variable` is the value of `SSH_AUTH_SOCK`, which the application reads once.
///
/// # Errors
///
/// [`AgentError`].
pub async fn connect(
    which: &AgentAddress,
    variable: Option<OsString>,
) -> Result<AgentStream, AgentError> {
    match tokio::time::timeout(LIMIT, sys::connect(which, variable)).await {
        Ok(result) => result.map(AgentStream),
        Err(_elapsed) => Err(AgentError::TimedOut),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_for_logs_names_no_path() {
        let named = AgentAddress::At(PathBuf::from("/home/somebody/agent"));
        assert_eq!(format!("{named:?}"), "At(..)");
        assert_eq!(format!("{:?}", AgentAddress::default()), "OfTheUser");
    }
}
