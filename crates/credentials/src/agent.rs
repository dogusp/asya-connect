//! The user's ssh-agent (RFC 9987): its keys, its signatures, and the session it is told about first
//! (`session-bind@openssh.com`, OpenSSH's `PROTOCOL.agent`).
//!
//! An agent is another program. It may lie, send nonsense or hang: every answer is bounded in size and
//! time, and a signature only counts when it holds for the key that was asked for. After an answer that
//! breaks the rules, or none, the connection is closed.

use std::ffi::OsString;
use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use asya_connect_hashivault::UserCertificate;
use asya_connect_hostkeys::{PublicKey, RsaHashes, verify};
use asya_connect_platform::agent::{AgentAddress, AgentError, connect};
use asya_connect_ssh_wire::{Binding, Plain};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::algorithm::{AGENT_SHA256, AGENT_SHA512, Algorithm};
use crate::session::ProvenSession;
use crate::wire::{Reader, put};

/// The longest answer: what OpenSSH's own client takes.
const MAX_ANSWER: usize = 256 * 1024;
/// The most keys that are read, as OpenSSH's client.
const MAX_LISTED: usize = 2048;
/// For a list, or for binding a session: nobody is asked for these.
const LIST_LIMIT: Duration = Duration::from_secs(10);
/// For a signature: many agents ask the user.
const SIGN_LIMIT: Duration = Duration::from_secs(120);

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;
const EXTENSION_FAILURE: u8 = 28;

/// Why the agent was of no use.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AgentProblem {
    /// There is none, or not one of the user's.
    #[error(transparent)]
    Connect(#[from] AgentError),
    /// It holds no key that can be used.
    #[error("the ssh-agent holds no keys")]
    Empty,
    /// It refused to sign: the user said no there, the key is gone, or it is kept for other servers.
    #[error("the ssh-agent didn't sign")]
    Refused,
    /// It did not answer in time.
    #[error("the ssh-agent did not answer in time")]
    TimedOut,
    /// The connection to it broke, or was closed after an earlier trouble.
    #[error("the ssh-agent closed the connection")]
    Ended,
    /// What it answered is not the protocol, or is a signature that does not hold.
    #[error("the ssh-agent gave a wrong answer")]
    Malformed,
    /// An RSA signature with SHA-1 was asked for.
    #[error("an outdated kind of signature (SHA-1) was asked for")]
    Sha1,
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// One connection to an agent, for one question at a time.
pub(crate) struct Connection {
    /// Taken out while a question is open. Whoever stops waiting for the answer leaves none behind, as
    /// the next answer would be to the last question.
    stream: Option<Box<dyn Stream>>,
}

impl Connection {
    pub(crate) fn over(stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static) -> Self {
        Self {
            stream: Some(Box::new(stream)),
        }
    }

    async fn ask(&mut self, request: &[u8], limit: Duration) -> Result<Vec<u8>, AgentProblem> {
        let mut stream = self.stream.take().ok_or(AgentProblem::Ended)?;
        let answer = timeout(limit, exchange(&mut stream, request))
            .await
            .map_err(|_elapsed| AgentProblem::TimedOut)??;
        self.stream = Some(stream);
        Ok(answer)
    }

    /// Ends it after an answer that is not one.
    fn malformed(&mut self) -> AgentProblem {
        self.stream = None;
        AgentProblem::Malformed
    }

    /// Tells the agent which session it signs for, so that it can refuse keys that are kept for other
    /// servers. One that doesn't know the question says no, which is fine.
    pub(crate) async fn bind(
        &mut self,
        binding: &Binding,
        is_forwarding: bool,
    ) -> Result<bool, AgentProblem> {
        let mut request = vec![EXTENSION];
        for part in [
            &b"session-bind@openssh.com"[..],
            &binding.host_key,
            &binding.session_id,
            &binding.signature,
        ] {
            put(&mut request, part);
        }
        request.push(u8::from(is_forwarding));
        let answer = self.ask(&request, LIST_LIMIT).await?;
        match answer[..] {
            [SUCCESS] => Ok(true),
            [FAILURE | EXTENSION_FAILURE] => Ok(false),
            _ => Err(self.malformed()),
        }
    }

    pub(crate) async fn list(&mut self) -> Result<Vec<Listed>, AgentProblem> {
        let answer = self.ask(&[REQUEST_IDENTITIES], LIST_LIMIT).await?;
        if answer == [FAILURE] {
            // A locked agent (`ssh-add -x`) says so, others give an empty list.
            return Ok(Vec::new());
        }
        listed(&answer).ok_or_else(|| self.malformed())
    }

    /// Gets a signature over `data`, and checks it. `key` is the public key or the certificate as the
    /// agent lists it, `public` the key it is for.
    pub(crate) async fn sign(
        &mut self,
        key: &[u8],
        public: &PublicKey,
        data: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, AgentProblem> {
        let flags = flags_for(public, flags)?;
        let mut request = vec![SIGN_REQUEST];
        put(&mut request, key);
        put(&mut request, data);
        request.extend_from_slice(&flags.to_be_bytes());
        let answer = self.ask(&request, SIGN_LIMIT).await?;
        if answer == [FAILURE] {
            return Err(AgentProblem::Refused);
        }
        signature(&answer)
            .filter(|blob| verify(public, data, blob, RsaHashes::Sha2).is_ok())
            .map(<[u8]>::to_vec)
            .ok_or_else(|| self.malformed())
    }
}

/// The flags that the agent gets. RSA without exactly one of the two would be SHA-1, or left to the agent.
/// They mean nothing for other kinds of keys: what a server writes there is not passed on.
fn flags_for(public: &PublicKey, flags: u32) -> Result<u32, AgentProblem> {
    if public.algorithm() != "ssh-rsa" {
        return Ok(0);
    }
    if public.bits() < 2048 {
        return Err(AgentProblem::Refused);
    }
    match flags {
        AGENT_SHA256 | AGENT_SHA512 => Ok(flags),
        _ => Err(AgentProblem::Sha1),
    }
}

async fn exchange(stream: &mut Box<dyn Stream>, request: &[u8]) -> Result<Vec<u8>, AgentProblem> {
    let ended = |_error: io::Error| AgentProblem::Ended;
    let mut framed = Vec::with_capacity(request.len() + 4);
    put(&mut framed, request);
    stream.write_all(&framed).await.map_err(ended)?;
    stream.flush().await.map_err(ended)?;
    let length = stream.read_u32().await.map_err(ended)?;
    let length = usize::try_from(length).map_err(|_| AgentProblem::Malformed)?;
    if !(1..=MAX_ANSWER).contains(&length) {
        return Err(AgentProblem::Malformed);
    }
    let mut answer = vec![0; length];
    stream.read_exact(&mut answer).await.map_err(ended)?;
    Ok(answer)
}

/// A key the agent says it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    pub(crate) key: Vec<u8>,
    pub(crate) comment: Plain<256>,
}

/// `SSH_AGENT_IDENTITIES_ANSWER`.
fn listed(answer: &[u8]) -> Option<Vec<Listed>> {
    let mut reader = Reader::new(answer);
    if reader.byte()? != IDENTITIES_ANSWER {
        return None;
    }
    let count = usize::try_from(reader.number()?).ok()?;
    let mut keys = Vec::new();
    for _ in 0..count.min(MAX_LISTED) {
        let key = reader.string()?.to_vec();
        let comment = Plain::new(&String::from_utf8_lossy(reader.string()?));
        keys.push(Listed { key, comment });
    }
    (count > MAX_LISTED || reader.is_empty()).then_some(keys)
}

/// `SSH_AGENT_SIGN_RESPONSE`.
fn signature(answer: &[u8]) -> Option<&[u8]> {
    let mut reader = Reader::new(answer);
    if reader.byte()? != SIGN_RESPONSE {
        return None;
    }
    let blob = reader.string()?;
    reader.is_empty().then_some(blob)
}

/// The agent that a connection may use. Cloning names the same one; nothing is connected.
#[derive(Debug, Clone)]
pub struct UsersAgent {
    address: AgentAddress,
    variable: Option<OsString>,
}

impl UsersAgent {
    /// The agent at `address`; `variable` is the value of `SSH_AUTH_SOCK`.
    pub fn new(address: AgentAddress, variable: Option<OsString>) -> Self {
        Self { address, variable }
    }

    /// Connects, and tells the agent the session first.
    pub(crate) async fn connect(
        &self,
        session: &ProvenSession,
        is_forwarding: bool,
    ) -> Result<Connection, AgentProblem> {
        let mut agent = Connection::over(connect(&self.address, self.variable.clone()).await?);
        agent.bind(session.binding(), is_forwarding).await?;
        Ok(agent)
    }
}

/// A key of the agent that can be offered.
#[derive(Debug, Clone)]
pub(crate) struct Offered {
    pub(crate) listed: Listed,
    pub(crate) public: PublicKey,
    pub(crate) certificate: Option<UserCertificate>,
}

/// The keys of a list that can sign in, in the order to try them: certificates first, then plain keys, as
/// the agent has them; the one that worked last time for this host before all others.
pub(crate) fn in_order(
    keys: Vec<Listed>,
    last: Option<&[u8; 32]>,
    now: SystemTime,
) -> Vec<Offered> {
    let mut keys: Vec<Offered> = keys
        .into_iter()
        .filter_map(|listed| {
            let (public, certificate) = match UserCertificate::from_wire(&listed.key) {
                Ok(certificate) if certificate.is_valid_at(now) => {
                    (certificate.key().clone(), Some(certificate))
                }
                Ok(_) => return None,
                Err(_) => (PublicKey::from_wire(&listed.key).ok()?, None),
            };
            let signs = crate::algorithm::of_key(&public.algorithm())
                .next()
                .is_some()
                && (public.algorithm() != "ssh-rsa" || public.bits() >= 2048);
            signs.then_some(Offered {
                listed,
                public,
                certificate,
            })
        })
        .collect();
    keys.sort_by_key(|key| {
        let worked = last.is_some_and(|last| key.public.fingerprint().as_bytes() == last);
        (!worked, key.certificate.is_none())
    });
    keys
}

/// A key that signs in the agent.
#[derive(Clone)]
pub(crate) struct AgentKey {
    connection: Arc<Mutex<Connection>>,
    key: Arc<[u8]>,
}

impl AgentKey {
    pub(crate) fn new(connection: Arc<Mutex<Connection>>, listed: &Listed) -> Self {
        Self {
            connection,
            key: Arc::from(listed.key.as_slice()),
        }
    }

    pub(crate) async fn sign(
        &self,
        public: &PublicKey,
        data: &[u8],
        algorithm: &Algorithm,
    ) -> Result<Vec<u8>, AgentProblem> {
        let mut connection = self.connection.lock().await;
        connection
            .sign(&self.key, public, data, algorithm.agent_flags)
            .await
    }
}

/// The answers of an agent, for the fuzzer.
#[cfg(feature = "fuzzing")]
pub(crate) fn read_answer(answer: &[u8]) {
    if let Some(keys) = listed(answer) {
        assert!(keys.len() <= MAX_LISTED);
        let count = keys.len();
        assert!(in_order(keys, Some(&[0; 32]), SystemTime::UNIX_EPOCH).len() <= count);
    }
    if let Some(blob) = signature(answer) {
        assert!(blob.len() < answer.len());
    }
}

#[cfg(test)]
pub(crate) mod tests;
