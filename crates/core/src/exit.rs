//! How a session's worker ended, classified for the interface.

use std::fmt;

/// How a session's worker ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerExit {
    /// It exited with status 0: the session ended as asked, or after its channel closed.
    Ended,
    /// It exited with another status (`asya_connect_worker::exit_code`): it reported a fatal error,
    /// could not start, or panicked.
    Failed {
        /// The exit status.
        status: i32,
    },
    /// Its sandbox ended it (Linux: `SIGSYS`, seccomp's answer to a forbidden system call): the
    /// session's code tried something a worker may never do, which may mean the server attacked
    /// it. The other systems refuse the call and let the worker go on, so they never say this.
    StoppedBySandbox,
    /// It crashed, or somebody else ended it (the system when memory ran out, the user).
    Crashed {
        /// The signal's number (Linux, macOS), or the exception's code (Windows, from
        /// 0x80000000 on).
        code: i64,
    },
    /// Asya Connect ended it: it did not answer in time, broke the protocol, or did not exit
    /// within its grace period.
    Killed,
    /// It has ended, and how is not known, as something else in this process collected it (macOS).
    Untold,
    /// It could not be collected in time after Asya Connect ended it (it is collected later, in the
    /// background).
    Unknown,
}

impl WorkerExit {
    /// Classifies what the system reported; `killed` says whether Asya Connect ended it.
    pub(crate) fn classify(exit: asya_connect_sandbox::WorkerExit, killed: bool) -> Self {
        use asya_connect_sandbox::WorkerExit as Raw;
        match exit {
            Raw::Exited(0) => Self::Ended,
            Raw::Exited(status) => Self::Failed { status },
            // Also when we ended it: its sandbox was first, whatever Asya Connect did next.
            Raw::StoppedBySandbox => Self::StoppedBySandbox,
            Raw::Crashed(COLLECTED_ELSEWHERE) => Self::Untold,
            Raw::Crashed(code) if killed && ENDED_BY_US.contains(&code) => Self::Killed,
            Raw::Crashed(code) => Self::Crashed { code },
        }
    }

    /// Whether the sandbox stopped the worker (the DESIGN's "the session was stopped by its
    /// sandbox").
    pub fn stopped_by_sandbox(&self) -> bool {
        *self == Self::StoppedBySandbox
    }
}

/// What [`asya_connect_sandbox::Worker::kill`] leaves: `SIGKILL` (Linux, macOS) and the exit code it
/// uses on Windows. Neither number means anything else on the other systems.
const ENDED_BY_US: [i64; 2] = [9, 0xE0A5_7A00];

/// What the sandbox says on macOS when somebody else collected the worker.
const COLLECTED_ELSEWHERE: i64 = 0;

/// `SIGABRT` on Linux and macOS: what Rust does when memory it asked for is refused. A panic exits with a
/// status of its own instead.
const ABORTED: i64 = 6;

/// From here on a code is an exception of Windows'.
const EXCEPTIONS: i64 = 0x8000_0000;

impl fmt::Display for WorkerExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ended => f.write_str("the session ended"),
            Self::Failed { status } => {
                write!(f, "the session's worker failed (exit status {status})")
            }
            Self::StoppedBySandbox => f.write_str("the session was stopped by its sandbox"),
            Self::Crashed { code } if *code >= EXCEPTIONS => {
                write!(f, "the session's worker crashed (exception {code:#010X})")
            }
            Self::Crashed { code: ABORTED } => write!(
                f,
                "the session's worker stopped itself (signal {ABORTED}); it may have needed more memory \
                 than a session may take"
            ),
            Self::Crashed { code } => {
                write!(f, "the session's worker crashed (signal {code})")
            }
            Self::Killed => f.write_str("the session's worker was stopped by Asya Connect"),
            Self::Untold => f.write_str("the session's worker ended, and how is not known"),
            Self::Unknown => f.write_str("the session's worker did not end in time"),
        }
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_sandbox::WorkerExit as Raw;

    use super::*;

    const SIGKILL: i64 = 9;
    const SIGSEGV: i64 = 11;
    const ACCESS_VIOLATION: i64 = 0xC000_0005;

    #[test]
    fn exits_are_classified() {
        let cases = [
            (Raw::Exited(0), false, WorkerExit::Ended),
            (Raw::Exited(0), true, WorkerExit::Ended),
            (Raw::Exited(70), false, WorkerExit::Failed { status: 70 }),
            (Raw::Exited(9), true, WorkerExit::Failed { status: 9 }),
            (Raw::StoppedBySandbox, false, WorkerExit::StoppedBySandbox),
            (Raw::StoppedBySandbox, true, WorkerExit::StoppedBySandbox),
            (Raw::Crashed(SIGKILL), true, WorkerExit::Killed),
            (Raw::Crashed(0xE0A5_7A00), true, WorkerExit::Killed),
            // The system when memory ran out, not Asya Connect.
            (
                Raw::Crashed(SIGKILL),
                false,
                WorkerExit::Crashed { code: SIGKILL },
            ),
            (
                Raw::Crashed(SIGSEGV),
                true,
                WorkerExit::Crashed { code: SIGSEGV },
            ),
            (
                Raw::Crashed(ACCESS_VIOLATION),
                true,
                WorkerExit::Crashed {
                    code: ACCESS_VIOLATION,
                },
            ),
            // Nobody knows, whether we ended it or not.
            (Raw::Crashed(0), false, WorkerExit::Untold),
            (Raw::Crashed(0), true, WorkerExit::Untold),
        ];
        for (raw, killed, expected) in cases {
            assert_eq!(WorkerExit::classify(raw, killed), expected, "{raw:?}");
        }
    }

    #[test]
    fn a_crash_is_named_as_its_system_names_it() {
        let text = |code| WorkerExit::Crashed { code }.to_string();
        assert!(text(SIGSEGV).ends_with("(signal 11)"));
        assert_eq!(
            text(ABORTED),
            "the session's worker stopped itself (signal 6); it may have needed more memory than a \
             session may take"
        );
        assert!(text(ACCESS_VIOLATION).ends_with("(exception 0xC0000005)"));
    }

    #[test]
    fn the_sandbox_sentence_is_the_design_s() {
        assert!(WorkerExit::StoppedBySandbox.stopped_by_sandbox());
        assert!(!WorkerExit::Killed.stopped_by_sandbox());
        assert_eq!(
            WorkerExit::StoppedBySandbox.to_string(),
            "the session was stopped by its sandbox"
        );
    }
}
