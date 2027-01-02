//! What a server asks of the user's agent, and what it gets (docs/SSH.md section 10.5). The worker
//! takes the agent's protocol apart; only this reaches the main process.

use asya_connect_ipc::{BoundedBytes, BoundedVec, MAX_PROTOCOL_BYTES};
use serde::{Deserialize, Serialize};

use crate::codec::{Check, encoded_size};
use crate::error::WireError;
use crate::event::Binding;
use crate::text::Plain;
use crate::types::{KeyBlob, SignatureBlob, check_blob};

/// The most keys of an agent that a server is told of.
pub const MAX_AGENT_KEYS: usize = 128;

/// What is around the keys of an [`AgentAnswer::Keys`] in its message: the numbers of two variants,
/// the request's number and the list's length, rounded up.
const AROUND_KEYS: usize = 32;

/// A question for the user's agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentAsk {
    /// Which keys it has.
    List,
    /// A signature.
    Sign {
        /// With this key.
        key: KeyBlob,
        /// Over exactly these bytes. What they are for is read out of them, not believed.
        data: BoundedBytes<{ 24 * 1024 }>,
        /// The agent protocol's flags: which hash an RSA key is to use.
        flags: u32,
    },
    /// The next hop's `session-bind@openssh.com`; the `bool` is its `is_forwarding`.
    Bind(Binding, bool),
    /// The server closed this channel to the agent.
    Closed,
}

impl Check for AgentAsk {
    fn check(&self) -> Result<(), WireError> {
        match self {
            AgentAsk::Bind(binding, _) => binding.check(),
            AgentAsk::Sign { key, .. } => check_blob(key),
            AgentAsk::List | AgentAsk::Closed => Ok(()),
        }
    }
}

/// A key the agent has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentKeyLine {
    /// The public key or certificate.
    pub key: KeyBlob,
    /// Its comment.
    pub comment: Plain<256>,
}

/// The answer to an [`AgentAsk`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentAnswer {
    /// The keys, as many as fit one message ([`AgentAnswer::keys`]).
    Keys(BoundedVec<AgentKeyLine, MAX_AGENT_KEYS>),
    /// The signature.
    Signature(SignatureBlob),
    /// It was done, and there is nothing to say.
    Done,
    /// It was refused, or failed.
    Failed,
}

impl Check for AgentAnswer {
    fn check(&self) -> Result<(), WireError> {
        match self {
            AgentAnswer::Keys(lines) => lines.iter().try_for_each(|line| check_blob(&line.key)),
            AgentAnswer::Signature(signature) => check_blob(signature),
            AgentAnswer::Done | AgentAnswer::Failed => Ok(()),
        }
    }
}

impl AgentAnswer {
    /// The keys in their order, as many as fit one message, and how many were left out. One that is
    /// too large for what is left is passed over, so that it does not hide those after it, and so is one
    /// of no bytes, which no message may have.
    ///
    /// # Errors
    ///
    /// [`WireError::Encode`], which a key cannot cause today.
    pub fn keys(
        lines: impl IntoIterator<Item = AgentKeyLine>,
    ) -> Result<(AgentAnswer, usize), WireError> {
        let mut room = MAX_PROTOCOL_BYTES - AROUND_KEYS;
        let mut taken = Vec::new();
        let mut left_out = 0;
        for line in lines {
            let size = encoded_size(&line)?;
            if !line.key.is_empty() && taken.len() < MAX_AGENT_KEYS && size <= room {
                room -= size;
                taken.push(line);
            } else {
                left_out += 1;
            }
        }
        let taken = BoundedVec::new(taken).map_err(|error| WireError::TooLarge {
            len: error.len,
            max: error.max,
        })?;
        Ok((AgentAnswer::Keys(taken), left_out))
    }
}
