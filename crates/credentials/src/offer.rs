//! The keys to offer when an agent is asked, in their order.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use asya_connect_hashivault::UserCertificate;
use asya_connect_hostkeys::PublicKey;
use tokio::sync::Mutex;

use crate::agent::{AgentKey, AgentProblem, Connection, Listed, Offered, UsersAgent, in_order};
use crate::error::Note;
use crate::label::{KeyFrom, KeyLabel};
use crate::session::ProvenSession;
use crate::signing::{HeldKey, SigningKey, Source};

/// The most keys of an agent that are offered: servers count tries, and most allow six.
const MAX_OFFERED: usize = 16;

/// A key that a file names.
pub(crate) struct FileKey {
    pub(crate) label: KeyLabel,
    pub(crate) public: PublicKey,
    /// `None` when only the public half is there, and the agent has the other.
    pub(crate) held: Option<Arc<HeldKey>>,
}

/// A certificate in a file, and the file.
pub(crate) struct FileCertificate {
    pub(crate) path: PathBuf,
    pub(crate) certificate: UserCertificate,
}

/// What files add to an agent's keys, or stand for without one (OpenSSH's way).
#[derive(Default)]
pub(crate) struct Files {
    pub(crate) keys: Vec<FileKey>,
    pub(crate) certificates: Vec<FileCertificate>,
    pub(crate) only_these: bool,
}

/// The keys of an agent, and for OpenSSH's way those of files, before the agent was asked.
pub struct AgentKeys {
    pub(crate) agent: Option<UsersAgent>,
    /// `None`: the agent's keys alone, and then it has to be of use.
    pub(crate) files: Option<Files>,
    pub(crate) last: Option<[u8; 32]>,
}

/// The keys to try with a server.
pub struct Offer {
    /// The keys, in this order.
    pub keys: Vec<SigningKey>,
    /// How many the agent holds, for "Your agent holds 9".
    pub held: usize,
    /// What to write into the log.
    pub notes: Vec<Note>,
}

impl AgentKeys {
    /// Connects to the agent, tells it the session, and lists its keys.
    ///
    /// # Errors
    /// [`AgentProblem`] when the agent alone was wanted. In OpenSSH's way that is a note, and the files
    /// are left.
    pub async fn open(&self, session: &ProvenSession) -> Result<Offer, AgentProblem> {
        let asked = match &self.agent {
            Some(agent) => Self::ask(agent, session).await.map(Some),
            None => Ok(None),
        };
        self.with(asked, SystemTime::now())
    }

    async fn ask(
        agent: &UsersAgent,
        session: &ProvenSession,
    ) -> Result<(Connection, Vec<Listed>), AgentProblem> {
        let mut connection = agent.connect(session, false).await?;
        let keys = connection.list().await?;
        Ok((connection, keys))
    }

    pub(crate) fn with(
        &self,
        asked: Result<Option<(Connection, Vec<Listed>)>, AgentProblem>,
        now: SystemTime,
    ) -> Result<Offer, AgentProblem> {
        let mut notes = Vec::new();
        let (held, mut agents) = match asked {
            Ok(Some((connection, listed))) => {
                let held = listed.len();
                let connection = Arc::new(Mutex::new(connection));
                let keys = in_order(listed, self.last.as_ref(), now);
                (held, with_connection(keys, &connection))
            }
            Ok(None) => (0, Vec::new()),
            Err(problem) if self.files.is_some() => {
                notes.push(Note::Agent(problem));
                (0, Vec::new())
            }
            Err(problem) => return Err(problem),
        };
        let mut keys = match &self.files {
            None if agents.is_empty() => return Err(AgentProblem::Empty),
            None => {
                agents.truncate(MAX_OFFERED);
                agents.into_iter().map(|agent| agent.key).collect()
            }
            Some(files) => files.order(agents, &mut notes),
        };
        // What worked last time comes before all, as most servers allow six tries.
        keys.sort_by_key(|key: &SigningKey| {
            self.last
                .is_none_or(|last| *key.public().fingerprint().as_bytes() != last)
        });
        Ok(Offer { keys, held, notes })
    }
}

/// A key of the agent, ready, and as the agent lists it.
struct FromAgent {
    key: SigningKey,
    source: AgentKey,
}

fn with_connection(keys: Vec<Offered>, connection: &Arc<Mutex<Connection>>) -> Vec<FromAgent> {
    keys.into_iter()
        .filter_map(|offered| {
            let source = AgentKey::new(Arc::clone(connection), &offered.listed);
            let label = KeyLabel {
                from: KeyFrom::Agent(offered.listed.comment),
                public: None,
            };
            let key = SigningKey::new(
                label,
                offered.public,
                offered.certificate,
                Source::Agent(source.clone()),
            )?;
            Some(FromAgent { key, source })
        })
        .collect()
}

impl Files {
    /// OpenSSH's order (`pubkey_prepare` of `sshconnect2.c`): certificates of files, the agent's keys
    /// that files name, its others, and keys that only files have.
    fn order(&self, agents: Vec<FromAgent>, notes: &mut Vec<Note>) -> Vec<SigningKey> {
        // The private half of a public key: the agent has it open, a file perhaps not.
        let source_of = |public: &PublicKey| {
            let plain = agents
                .iter()
                .find(|agent| agent.key.certificate().is_none() && agent.key.public() == public);
            let in_file = self.keys.iter().find(|key| key.public == *public);
            match (plain, in_file) {
                (Some(agent), _) => Some((
                    agent.key.label().clone(),
                    Source::Agent(agent.source.clone()),
                )),
                (None, Some(key)) => key
                    .held
                    .as_ref()
                    .map(|held| (key.label.clone(), Source::Held(Arc::clone(held)))),
                (None, None) => None,
            }
        };
        let mut keys: Vec<SigningKey> = Vec::new();
        for file in &self.certificates {
            // Named, and beside its key too.
            if keys
                .iter()
                .any(|key| key.offered() == file.certificate.to_wire())
            {
                continue;
            }
            let public = file.certificate.key();
            let key = source_of(public).and_then(|(label, source)| {
                SigningKey::new(
                    label,
                    public.clone(),
                    Some(file.certificate.clone()),
                    source,
                )
            });
            match key {
                Some(key) => keys.push(key),
                None => notes.push(Note::CertificateFile(file.path.clone(), None)),
            }
        }
        let is_named = |agent: &FromAgent| {
            agent.key.certificate().is_none()
                && self
                    .keys
                    .iter()
                    .any(|key| key.public == *agent.key.public())
        };
        let (named, others): (Vec<_>, Vec<_>) = agents
            .iter()
            .filter(|agent| keys.iter().all(|key| key.offered() != agent.key.offered()))
            .partition(|agent| is_named(agent));
        let others = if self.only_these { Vec::new() } else { others };
        let agents_part: Vec<SigningKey> = named
            .into_iter()
            .chain(others)
            .take(MAX_OFFERED)
            .map(|agent| agent.key.clone())
            .collect();
        let in_agent = |key: &FileKey| {
            agents
                .iter()
                .any(|agent| agent.key.certificate().is_none() && *agent.key.public() == key.public)
        };
        let only_in_files = self
            .keys
            .iter()
            .filter(|key| !in_agent(key))
            .filter_map(|key| {
                let held = Arc::clone(key.held.as_ref()?);
                SigningKey::new(
                    key.label.clone(),
                    key.public.clone(),
                    None,
                    Source::Held(held),
                )
            });
        keys.extend(agents_part);
        keys.extend(only_in_files);
        keys
    }
}

#[cfg(test)]
mod tests;
