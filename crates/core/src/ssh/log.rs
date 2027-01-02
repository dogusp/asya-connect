//! The log of one session (docs/SSH.md 7.6): what happened, for "Show log".
//!
//! An entry is a value with its numbers and names; [`words::line`](super::words::line) makes the sentence.
//! Passwords, keys, answers and what is in a terminal cannot be in it, as no entry takes them. Names of
//! hosts, users and files are. It is in memory only, and a file only when the user saves one.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use asya_connect_broker::{ProgramExit, Target};
use asya_connect_credentials::{KeyLabel, Note};
use asya_connect_hostkeys::{CertificateOutcome, NotUpdated, PublicKey};
use asya_connect_ssh_wire::{
    Agreed, ChannelRefused, Exit, Lost, MethodSet, NoteCode, Plain, TerminalId,
};
use asya_connect_state::StateError;

use super::types::{HowSignedIn, Named, SshProblem, TrustedBecause};

/// How many entries are kept. The oldest go first.
pub const MAX_LOG_ENTRIES: usize = 2_000;

/// Who reads an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    /// Everybody.
    Plain,
    /// Who switched "Everything" on.
    Everything,
    /// Everybody, as it is what went wrong.
    Failed,
}

/// One entry.
#[derive(Debug, Clone)]
pub struct LogEntry {
    /// Its number. The first is 1, and none is left out.
    pub number: u64,
    /// When.
    pub at: SystemTime,
    /// For whom.
    pub level: LogLevel,
    /// The server of the way that it is about: the name of its connection.
    pub hop: Option<Arc<str>>,
    /// What.
    pub what: Arc<LogLine>,
}

/// What an entry says.
#[derive(Debug)]
#[non_exhaustive]
pub enum LogLine {
    /// A setting of `~/.ssh/config` is not followed.
    NotUsed {
        /// Its keyword.
        keyword: String,
        /// Which of several.
        which: Option<String>,
    },
    /// The user approved what the connection does.
    Approved,
    /// A shared jump host is used.
    Shared,
    /// Its worker runs.
    WorkerStarted {
        /// Its process.
        pid: u32,
    },
    /// A connection is made.
    Connecting(Target),
    /// It is there.
    Connected {
        /// The address.
        peer: SocketAddr,
        /// How many addresses did not answer before.
        failed: usize,
        /// How long it took.
        after: Duration,
    },
    /// It goes through the jump host of that name.
    Through(Arc<str>),
    /// The proxy command runs.
    ProxyStarted,
    /// A line that the proxy command wrote.
    ProxySaid(String),
    /// The proxy command wrote more than is kept.
    ProxyCut,
    /// The proxy command ended.
    ProxyEnded(ProgramExit),
    /// What the server calls its program.
    Server(Plain<255>),
    /// The server showed this host key.
    HostKey(PublicKey),
    /// The host key is trusted.
    Trusted(TrustedBecause),
    /// The host key's certificate does not count.
    CertificateNotCounted(CertificateOutcome),
    /// A file of known hosts could not be read.
    KnownHostsUnread(PathBuf),
    /// So many lines of known hosts could not be read.
    KnownHostsSkipped(usize),
    /// The algorithms.
    Agreed(Agreed),
    /// The server's banner.
    Banner(Plain<8192>),
    /// A sign-in step begins.
    Trying(HowSignedIn),
    /// The key signed.
    Signed(Box<KeyLabel>),
    /// A step was refused, or was right and is not enough.
    NotYet {
        /// It was right.
        partial: bool,
        /// What the server takes now.
        left: MethodSet,
    },
    /// The server told something in the sign-in, and asked nothing.
    Told(Plain<4096>),
    /// The key does not count, and the next one is tried.
    KeySkipped {
        /// Which.
        key: Box<KeyLabel>,
        /// Why.
        why: SshProblem,
    },
    /// What the credentials say.
    Credential(Note),
    /// The user is signed in.
    SignedIn(HowSignedIn),
    /// The server never asked for what the connection signs in with.
    SignedInWithout(Named),
    /// The server let the user in without asking for anything, and nothing was named to sign in with.
    AskedNothing,
    /// The server proved that it has another key, which is only remembered.
    Announced(PublicKey),
    /// Nothing that the server announced is remembered.
    AnnouncedNotKept(NotUpdated),
    /// The server did not prove a key that it announced.
    AnnouncedNotProven(PublicKey),
    /// The server announced its keys, and a saved one is not among them. Nothing is removed.
    NoLongerNamed(PublicKey),
    /// Local state could not be written.
    NotRemembered(StateError),
    /// What the worker noted.
    Worker(NoteCode),
    /// A terminal has a shell.
    TerminalOpened(TerminalId),
    /// A terminal has none.
    TerminalRefused(TerminalId, ChannelRefused),
    /// The shell in a terminal ended.
    TerminalEnded(TerminalId, Exit),
    /// A terminal's output was written to a file.
    OutputSaved(u64),
    /// The computer slept, and the connection is looked at.
    Slept,
    /// The connection ended.
    Lost(Lost),
    /// It is made again after this long.
    TryingAgain(Duration),
    /// It is made again because the server did not wait for the answer.
    AgainAfterAnswer,
    /// An answer that fits no open question was ignored.
    AnswerIgnored(&'static str),
    /// Something went wrong.
    Problem(SshProblem),
}

#[derive(Debug, Default)]
struct Ring {
    written: u64,
    entries: VecDeque<LogEntry>,
}

/// The log of one session. Clones are the same log.
#[derive(Debug, Clone, Default)]
pub struct SessionLog {
    ring: Arc<Mutex<Ring>>,
}

impl SessionLog {
    /// Writes an entry, and says how many were written in all.
    pub(crate) fn write(&self, level: LogLevel, hop: Option<Arc<str>>, what: LogLine) -> u64 {
        let mut ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        ring.written += 1;
        let number = ring.written;
        if ring.entries.len() >= MAX_LOG_ENTRIES {
            ring.entries.pop_front();
        }
        ring.entries.push_back(LogEntry {
            number,
            at: SystemTime::now(),
            level,
            hop,
            what: Arc::new(what),
        });
        number
    }

    /// Every entry after the one of that number that is still there; 0 for all.
    pub fn after(&self, number: u64) -> Vec<LogEntry> {
        let ring = self.ring.lock().unwrap_or_else(PoisonError::into_inner);
        ring.entries
            .iter()
            .filter(|entry| entry.number > number)
            .cloned()
            .collect()
    }

    /// How many were written in all.
    pub fn written(&self) -> u64 {
        self.ring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .written
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_entries_go_first() {
        let log = SessionLog::default();
        let more = 5;
        for _ in 0..MAX_LOG_ENTRIES + more {
            log.write(LogLevel::Plain, None, LogLine::Approved);
        }
        let all = log.after(0);
        assert_eq!(all.len(), MAX_LOG_ENTRIES);
        assert_eq!(all[0].number, more as u64 + 1);
        assert_eq!(log.written(), (MAX_LOG_ENTRIES + more) as u64);
        assert_eq!(log.clone().after(log.written() - 2).len(), 2);
        assert!(log.after(log.written()).is_empty());
    }
}
