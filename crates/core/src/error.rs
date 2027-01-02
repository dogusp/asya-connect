//! The typed errors of the core. The interface turns each into the sentence the DESIGN asks for,
//! with the chain behind Show log.

use std::io;
use std::path::PathBuf;

use asya_connect_ipc::FatalReport;
use asya_connect_sandbox::Why;

use crate::exit::WorkerExit;
use crate::isolation::Isolation;

/// Why one of our programs was not found.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LocateError {
    /// The path of the running program could not be read.
    #[error("could not find where Asya Connect itself is installed")]
    OwnPath(#[source] io::Error),
    /// The running program's path is not absolute.
    #[error("the path of Asya Connect itself is not absolute")]
    NotAbsolute,
    /// No candidate is an executable file: the installation is incomplete.
    #[error("{program} is not installed next to Asya Connect (looked at {})", display_paths(.tried))]
    NotFound {
        /// The name of the program's file.
        program: &'static str,
        /// The places looked at, in order.
        tried: Vec<PathBuf>,
    },
}

fn display_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Why a session configuration was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// A timeout or interval is zero.
    #[error("the session timeout {which} must be longer than zero")]
    ZeroDuration {
        /// Which one.
        which: &'static str,
    },
    /// A timeout or interval is longer than [`crate::Timeouts::MAX`].
    #[error("the session timeout {which} must not be longer than an hour")]
    TooLong {
        /// Which one.
        which: &'static str,
    },
}

/// Why a worker or helper was not started, or was ended again because it is not locked in. Nothing of
/// it runs any more.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProcessError {
    /// This computer cannot lock a worker in completely. On Linux the user may allow reduced isolation
    /// (Settings → Security); elsewhere there is no such thing. Nothing was started.
    #[error("this computer cannot isolate sessions fully: {}", why_text(.why))]
    InsufficientIsolation {
        /// What is missing.
        why: Why,
    },
    /// Its channel could not be created.
    #[error("could not create the worker's channel")]
    Channel(#[source] asya_connect_ipc::Error),
    /// The process could not be started.
    #[error("could not start the worker")]
    Spawn(#[source] asya_connect_sandbox::SpawnError),
    /// The process could not be watched.
    #[error("could not watch the worker")]
    Watch(#[source] io::Error),
    /// A blocking step did not finish: the runtime is shutting down.
    #[error("the start was interrupted")]
    Interrupted(#[source] tokio::task::JoinError),
    /// It reported a lock that lacks what holds a lock together (on Linux the filter of system calls;
    /// on the other systems any part), which no worker that locked itself in does.
    #[error("the worker reported that it is not locked in")]
    NoLock,
    /// What the system says about it contradicts its report, or the system could not say.
    #[error("the worker is not locked in as it reported")]
    NotConfined(#[source] asya_connect_sandbox::InspectError),
    /// Its isolation is reduced and the user has not allowed reduced isolation.
    #[error("the worker's isolation is reduced, and reduced isolation is not allowed")]
    ReducedIsolationRefused {
        /// What it achieved.
        isolation: Isolation,
    },
}

fn why_text(why: &Why) -> String {
    match why {
        Why::Kernel(_) => format!(
            "the kernel has no Landlock ABI {} and no user namespaces, and reduced isolation is not \
             allowed",
            asya_connect_sandbox::MIN_LANDLOCK_ABI
        ),
        Why::FunctionMissing(name) => format!("this macOS has no {name}"),
        Why::Refused { what, code } => format!("Windows refused {what} (error {code})"),
        // A reason added later.
        _ => "a part of the lock is missing".to_owned(),
    }
}

/// Why a session did not start. Any worker started for it has been ended and collected.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// Its worker could not be started, or is not locked in.
    #[error(transparent)]
    Process(#[from] ProcessError),
    /// A folder the session may use could not be opened.
    #[error("the folder {} cannot be given to the session", .path.display())]
    Folder {
        /// The folder.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// More folders than one worker can be given.
    #[error(
        "a session can be given {} folders, not {count}",
        asya_connect_sandbox::MAX_FOLDERS
    )]
    TooManyFolders {
        /// How many were to be given.
        count: usize,
    },
    /// The thread that opens the files of the session's folders could not be started (Windows).
    #[error("the session's folders cannot be used")]
    FolderThread(#[source] io::Error),
    /// The worker did not answer the handshake in time.
    #[error("the session's worker did not answer in time")]
    HandshakeTimeout,
    /// The worker is from another build of Asya Connect.
    #[error(
        "Asya Connect was updated while it was running; restart it (this side speaks protocol \
         {ours}, the worker {theirs})"
    )]
    VersionMismatch {
        /// This build's protocol version.
        ours: u32,
        /// The worker's.
        theirs: u32,
    },
    /// The handshake failed otherwise.
    #[error("the session's worker failed its handshake")]
    Handshake(#[source] asya_connect_ipc::Error),
    /// The worker did not report its lock in time.
    #[error("the session's worker did not report its sandbox in time")]
    ReadyTimeout,
    /// The worker could not lock itself in.
    #[error("the session's sandbox could not be set up: {}", plain(.report.detail.as_str()))]
    SandboxSetup {
        /// The worker's report.
        report: FatalReport,
        /// How it ended.
        exit: WorkerExit,
    },
    /// The worker reported another fatal error before it was ready.
    #[error("the session's worker failed: {}", plain(.report.detail.as_str()))]
    WorkerFailed {
        /// The worker's report.
        report: FatalReport,
        /// How it ended.
        exit: WorkerExit,
    },
    /// The worker ended before it was ready, without a report.
    #[error("{exit} before it started")]
    WorkerEnded {
        /// How it ended.
        exit: WorkerExit,
    },
    /// The worker sent something the protocol does not allow before it was ready.
    #[error("the session's worker broke the protocol")]
    Protocol(#[source] asya_connect_ipc::Error),
}

/// Text a worker wrote, made safe to show as plain text: every character a one-line text field
/// of Asya Connect refuses (`asya_connect_model::is_plain_line`: control characters, line and
/// paragraph separators, direction controls, format and other invisible characters) is written as
/// an escape (`\u{…}`); everything else stays as it is. Characters are judged one at a time, so
/// the few that writing needs between neighbours (a joiner inside an emoji) are escaped too:
/// for an error message, too much escaping is harmless and too little is not.
pub(crate) fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut one = [0u8; 4];
    for c in text.chars() {
        if asya_connect_model::is_plain_line(c.encode_utf8(&mut one)) {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_text_is_shown_plain() {
        assert_eq!(plain("ok text: é, 漢字, ü"), "ok text: é, 漢字, ü");
        assert_eq!(plain("a\u{1b}[31mb\nc"), "a\\u{1b}[31mb\\u{a}c");
        assert_eq!(plain("x\u{202e}y"), "x\\u{202e}y");
    }

    #[test]
    fn every_hidden_or_reordering_character_is_escaped() {
        let hidden = [
            '\u{0}',
            '\u{7}',
            '\u{9}',
            '\u{a}',
            '\u{d}',
            '\u{1b}',
            '\u{7f}',
            '\u{85}',
            '\u{9b}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{200e}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202a}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{206f}',
            '\u{feff}',
            '\u{fff9}',
            '\u{fffa}',
            '\u{fffb}',
            '\u{110bd}',
            '\u{1d173}',
            '\u{e0000}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{fe0f}',
            '\u{e0100}',
        ];
        for c in hidden {
            let shown = plain(&c.to_string());
            assert_eq!(
                shown,
                c.escape_unicode().to_string(),
                "U+{:04X}",
                u32::from(c)
            );
        }
    }

    #[test]
    fn a_computer_without_a_lock_is_told_why() {
        let text = |why| ProcessError::InsufficientIsolation { why }.to_string();
        assert!(text(Why::FunctionMissing("sandbox_init")).ends_with("no sandbox_init"));
        let refused = Why::Refused {
            what: "the container",
            code: 5,
        };
        assert!(text(refused).ends_with("refused the container (error 5)"));
    }

    #[test]
    fn a_report_s_control_characters_are_escaped_in_the_error() {
        let error = StartError::SandboxSetup {
            report: FatalReport {
                kind: asya_connect_ipc::FatalKind::SandboxSetup,
                detail: asya_connect_ipc::BoundedString::truncating("bad\u{1b}]0;title\u{7}"),
            },
            exit: WorkerExit::Failed { status: 70 },
        };
        let text = error.to_string();
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(text.ends_with("bad\\u{1b}]0;title\\u{7}"), "{text:?}");
    }
}
