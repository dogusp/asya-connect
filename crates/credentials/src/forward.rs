//! The user's agent, lent to a server (docs/SSH.md section 10.5).
//!
//! The worker takes the server's bytes apart; here are the questions that are left. Each channel has a
//! connection to the agent of its own, which is told first that it is forwarded and for which session, so
//! that the agent itself refuses what it was told to keep for other servers. What is asked about is what
//! is signed: [`AgentRequest`] holds the bytes its purpose was read out of.

use std::fmt;

use asya_connect_hostkeys::{HostKey, PublicKey, RsaHashes, verify};
use asya_connect_ssh_wire::{AgentKeyLine, Binding, SignatureBlob};

use crate::agent::{AgentProblem, Connection, UsersAgent};
use crate::session::ProvenSession;
use crate::signed_data::{Purpose, purpose};

/// The most sessions a channel names, as OpenSSH's agent takes (`AGENT_MAX_SESSION_IDS`).
const MAX_SESSIONS: usize = 16;

/// One channel from a server to the user's agent.
pub struct ForwardedAgent {
    agent: Connection,
    /// The sessions beyond this one that the server named, each with a host key that did sign it. That is no
    /// proof of whose session it is ([`ShownKey`]).
    sessions: Vec<(Vec<u8>, PublicKey)>,
}

/// A host key that signed the session which a sign-in is for. **It does not prove which server that is.**
///
/// Whoever holds a host key can sign any session's identifier with it. So a server can sign the one of its own
/// connection to another server, and the user's signature then signs in there. This is for the words "a server
/// that showed the key …, not proven" alone: it is text, no [`PublicKey`], so that no known host is looked up
/// with it and no name shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownKey {
    kind: &'static str,
    fingerprint: String,
}

impl ShownKey {
    fn new(key: &PublicKey) -> Self {
        Self {
            kind: key.key_type(),
            fingerprint: key.fingerprint().to_string(),
        }
    }

    /// Its kind, such as `ED25519`.
    pub fn kind(&self) -> &str {
        self.kind
    }

    /// Its fingerprint, as `ssh-keygen` writes it.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

/// What the server showed for the session that a sign-in is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// Nothing, or it does not matter: the signed bytes name the server themselves.
    Nothing,
    /// This key. Not proven.
    Key(ShownKey),
    /// Different keys for one session. At most one of them can be its server's.
    DifferentKeys,
}

/// A signature a server wants from the agent, to be asked about.
pub struct AgentRequest {
    key: Vec<u8>,
    public: PublicKey,
    data: Vec<u8>,
    flags: u32,
    purpose: Purpose,
    shown: Shown,
}

impl AgentRequest {
    /// The key that would sign, for its kind and fingerprint.
    pub fn key(&self) -> &PublicKey {
        &self.public
    }

    /// What it would sign.
    pub fn purpose(&self) -> &Purpose {
        &self.purpose
    }

    /// For [`Purpose::SignIn`]: the key of the server that is signed in to, where the signed bytes name it
    /// (`publickey-hostbound-v00@openssh.com`). The signature is good at no other.
    pub fn server(&self) -> Option<&PublicKey> {
        match &self.purpose {
            Purpose::SignIn { host_key, .. } => host_key.as_ref(),
            _ => None,
        }
    }

    /// For [`Purpose::SignIn`] without a [`server`](Self::server): what was shown for that session, and proves
    /// nothing.
    pub fn shown(&self) -> &Shown {
        &self.shown
    }
}

impl fmt::Debug for AgentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentRequest")
            .field("key", &self.public)
            .finish_non_exhaustive()
    }
}

impl ForwardedAgent {
    /// Connects to the agent for one channel of `session`.
    ///
    /// # Errors
    /// [`AgentProblem`]; the channel is then refused.
    pub async fn open(agent: &UsersAgent, session: &ProvenSession) -> Result<Self, AgentProblem> {
        Ok(Self::over(agent.connect(session, true).await?))
    }

    pub(crate) fn over(agent: Connection) -> Self {
        Self {
            agent,
            sessions: Vec::new(),
        }
    }

    /// The agent's keys, as it lists them.
    ///
    /// # Errors
    /// [`AgentProblem`]. After any but [`AgentProblem::Refused`] and [`AgentProblem::Sha1`] the channel is
    /// of no more use.
    pub async fn list(&mut self) -> Result<Vec<AgentKeyLine>, AgentProblem> {
        let keys = self.agent.list().await?;
        Ok(keys
            .into_iter()
            .filter_map(|listed| {
                Some(AgentKeyLine {
                    key: listed.key.try_into().ok()?,
                    comment: listed.comment,
                })
            })
            .collect())
    }

    /// The next hop's session, as the server names it. It is passed on to the agent only when the host key
    /// that is named with it did sign it; the agent makes of it what it does without us.
    ///
    /// # Errors
    /// As [`ForwardedAgent::list`]; [`AgentProblem::Refused`] when the signature does not hold.
    pub async fn bind(
        &mut self,
        binding: &Binding,
        is_forwarding: bool,
    ) -> Result<(), AgentProblem> {
        let host_key =
            PublicKey::from_wire(&binding.host_key).map_err(|_| AgentProblem::Refused)?;
        if self.sessions.len() >= MAX_SESSIONS
            || verify(
                &host_key,
                &binding.session_id,
                &binding.signature,
                RsaHashes::Sha2,
            )
            .is_err()
        {
            return Err(AgentProblem::Refused);
        }
        // Kept for the words of the question, whatever the agent makes of it.
        self.sessions.push((binding.session_id.to_vec(), host_key));
        if self.agent.bind(binding, is_forwarding).await? {
            Ok(())
        } else {
            // It doesn't know the question, or has a reason of its own. The server is told so.
            Err(AgentProblem::Refused)
        }
    }

    /// Looks at a signature the server wants, for the question to the user. Nothing is sent to the agent.
    ///
    /// # Errors
    /// [`AgentProblem::Refused`] for a key that can't be read.
    pub fn request(
        &self,
        key: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<AgentRequest, AgentProblem> {
        let public = HostKey::from_wire(key)
            .map_err(|_| AgentProblem::Refused)?
            .public_key()
            .clone();
        let purpose = purpose(data, &public);
        let shown = match &purpose {
            Purpose::SignIn {
                session_id,
                host_key: None,
                ..
            } => self.shown_for(session_id),
            _ => Shown::Nothing,
        };
        Ok(AgentRequest {
            key: key.to_vec(),
            public,
            data: data.to_vec(),
            flags,
            purpose,
            shown,
        })
    }

    fn shown_for(&self, session_id: &[u8]) -> Shown {
        let mut keys = self
            .sessions
            .iter()
            .filter(|(id, _)| id == session_id)
            .map(|(_, host_key)| host_key);
        match keys.next() {
            None => Shown::Nothing,
            Some(first) if keys.all(|other| other == first) => Shown::Key(ShownKey::new(first)),
            Some(_) => Shown::DifferentKeys,
        }
    }

    /// Has the agent sign, after the user said yes to this very request.
    ///
    /// # Errors
    /// As [`ForwardedAgent::list`]. [`AgentProblem::Sha1`]: the server wanted an RSA signature with SHA-1.
    pub async fn sign(&mut self, request: AgentRequest) -> Result<SignatureBlob, AgentProblem> {
        self.agent
            .sign(&request.key, &request.public, &request.data, request.flags)
            .await?
            .try_into()
            .map_err(|_| AgentProblem::Malformed)
    }
}

#[cfg(test)]
mod tests;
