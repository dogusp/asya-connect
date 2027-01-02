//! Every message of an SSH session between the main process and the worker that runs it
//! (docs/SSH.md section 3.2): plain data, used by both sides.
//!
//! The worker speaks SSH with the server; the main process decides about host keys, holds the keys
//! and passwords, and draws. [`SshCommand`] goes to the worker, [`SshEvent`] comes from it. Each
//! travels as the bytes of one `Protocol` message of `asya-connect-ipc`
//! ([`ProtocolBytes`](asya_connect_ipc::ProtocolBytes)), which does not look into them.
//!
//! # Nobody is believed
//!
//! The worker may have been taken over by the server it talks to. So:
//!
//! - every field whose length the other side chooses is bounded by its type, and the bound is
//!   checked before anything is allocated;
//! - what a type cannot say is checked when a message is decoded, and when it is encoded
//!   ([`WireError::Value`]): numbers of terminals and tunnels, names of algorithms, names of files, the
//!   length of a session's identifier;
//! - decoding refuses bytes that are left over;
//! - a server's text is [`Plain`]: made so by the worker, and made so again while decoding;
//! - a server's file names and paths are bytes ([`RemoteName`], [`RemotePath`]), never text.
//!
//! What a message **means** is not checked here: whether it may come now, whether a signature is
//! right, whether a job runs. That is for the two state machines (docs/SSH.md section 3.2, last
//! paragraph).
//!
//! # Secrets
//!
//! No message holds one of Asya Connect's. A password and the answers to a server's questions travel
//! beside their message, in memory of their own; [`SshCommand::companion`] says what must be there.
//! What the user types into a terminal is in a message, and can be a password: so `Debug` of a command
//! or an event gives its name and its numbers, an error names a field and never its value, and what
//! was encoded is wiped.
//!
//! # Changing a message
//!
//! Both sides come from one build, which the hello of `asya-connect-ipc` makes sure of: a change here
//! raises [`PROTOCOL_VERSION`](asya_connect_ipc::PROTOCOL_VERSION).

mod agent;
mod codec;
mod command;
mod error;
mod event;
mod files;
mod text;
mod types;

pub use agent::{AgentAnswer, AgentAsk, AgentKeyLine, MAX_AGENT_KEYS};
pub use command::{
    Companion, Connect, KeepAlive, MAX_ENVIRONMENT, MAX_HOST_KEY_ALGORITHMS, Method, SshCommand,
    TerminalOptions, TunnelTo, Variable,
};
pub use error::{CodecError, WireError};
pub use event::{
    Agreed, AlgorithmKind, Binding, ChannelKind, ChannelRefused, Exit, HandshakeProblem, Lost,
    MAX_KEYS_LEFT, MethodSet, NoteCode, Prompt, Questions, RsaBest, SshEvent, Tried, Wanted,
};
pub use files::{
    Extensions, FileCommand, FileEvent, FileFailure, Limits, LinkTo, MAX_PAGE_ENTRIES, Mark,
    NoSftp, Partial, RemoteEntry, RemoteKind,
};
pub use text::Plain;
pub use types::{
    Algorithm, Attempt, JobId, KeyBlob, MAX_PROMPTS, MAX_TERMINALS, MAX_TUNNELS, RemoteName,
    RemotePath, SESSION_ID, SignatureBlob, Step, TerminalId, TunnelKey,
};
