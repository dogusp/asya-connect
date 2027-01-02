//! Decodes arbitrary bytes as an event from the worker of an SSH session, which a server may have
//! taken over: never a panic, every text of a server is plain, and a message that decodes encodes back to
//! the same one.

#![no_main]

use asya_connect_ssh_wire::{Exit, FileEvent, FileFailure, Lost, SshEvent, WireError};
use asya_connect_terminal_wire::text;
use libfuzzer_sys::fuzz_target;

/// The words of a server in a failure.
fn words(failure: &FileFailure) -> Option<&str> {
    match failure {
        FileFailure::Server { text, .. } => Some(text.as_str()),
        FileFailure::NotFound
        | FileFailure::Denied
        | FileFailure::Exists
        | FileFailure::NoSpace
        | FileFailure::NotSupported
        | FileFailure::Changed
        | FileFailure::LocalDisk(_)
        | FileFailure::Timeout
        | FileFailure::Lost
        | FileFailure::NotAFile
        | FileFailure::TooLarge { .. }
        | FileFailure::Busy
        | FileFailure::BadPath
        | FileFailure::Nonsense
        | FileFailure::Displaced { .. }
        | FileFailure::Short { .. } => None,
    }
}

/// Every text of a server in an event. Nothing stands for the rest here, so that a new kind of message
/// does not go unseen. What a terminal says is checked where the window takes it
/// (`terminal_output_apply`).
fn texts(event: &SshEvent) -> Vec<&str> {
    match event {
        SshEvent::Server { version, .. } => vec![version.as_str()],
        SshEvent::Banner { text, .. } => vec![text.as_str()],
        SshEvent::Asked { questions, .. } => {
            let mut all = vec![questions.name.as_str(), questions.text.as_str()];
            all.extend(questions.prompts.iter().map(|one| one.text.as_str()));
            all
        }
        SshEvent::Lost { why, .. } => match why {
            Lost::ByServer { text, .. } => vec![text.as_str()],
            Lost::Closed
            | Lost::Reset
            | Lost::TimedOut
            | Lost::Silent
            | Lost::Handshake(_)
            | Lost::Protocol => Vec::new(),
        },
        SshEvent::OutputSaved { result, .. } => {
            result.as_ref().err().and_then(words).into_iter().collect()
        }
        SshEvent::TerminalClosed { exit, .. } => match exit {
            Exit::Signal(name) => vec![name.as_str()],
            Exit::Status(_) | Exit::Unknown => Vec::new(),
        },
        SshEvent::Files(event) => match event {
            FileEvent::Trouble { what, .. } => words(what).into_iter().collect(),
            // Names and paths are bytes.
            FileEvent::Ready { .. }
            | FileEvent::Failed { .. }
            | FileEvent::Page { .. }
            | FileEvent::Found { .. }
            | FileEvent::RealPath { .. }
            | FileEvent::Progress { .. }
            | FileEvent::Done { .. } => Vec::new(),
        },
        SshEvent::HostKey { .. }
        | SshEvent::Secured { .. }
        | SshEvent::Tried { .. }
        | SshEvent::SignatureWanted { .. }
        | SshEvent::RsaHash { .. }
        | SshEvent::HostKeysOffered { .. }
        | SshEvent::HostKeyProof { .. }
        | SshEvent::Quiet { .. }
        | SshEvent::TerminalOpened { .. }
        | SshEvent::TerminalFailed { .. }
        | SshEvent::Terminal { .. }
        | SshEvent::WayOpen { .. }
        | SshEvent::WayFailed { .. }
        | SshEvent::TunnelFailed { .. }
        | SshEvent::Remote { .. }
        | SshEvent::Traffic { .. }
        | SshEvent::Wants { .. }
        | SshEvent::AgentAsked { .. }
        | SshEvent::Note { .. } => Vec::new(),
    }
}

fuzz_target!(|bytes: &[u8]| {
    let Ok(event) = SshEvent::decode(bytes) else {
        return;
    };
    let _ = format!("{event:?}");
    for shown in texts(&event) {
        let unseen = |c: char| c.is_control() || text::is_bidi_control(c) || text::is_invisible(c);
        assert!(!shown.chars().any(unseen));
        // Joiners and selectors, which are judged by their neighbours.
        assert_eq!(text::plain(shown, shown.len()), shown);
    }
    // It can be longer than what came: making a text plain puts three bytes for one character that could
    // not be seen. That alone can take a message that was full over the limit.
    let encoded = match event.encode() {
        Ok(encoded) => encoded,
        Err(WireError::TooLarge { len, .. }) => {
            assert!(len > bytes.len());
            return;
        }
        Err(error) => panic!("what was decoded cannot be sent: {error}"),
    };
    let again = SshEvent::decode(&encoded).expect("what was encoded is a message");
    assert!(again == event);
});
