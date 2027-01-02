//! A worker that speaks no SSH and says it does: every message the main process gets from it is made up
//! here, without a server and without cryptography.
//!
//! [`Act::WellBehaved`] says what a session without any trouble says, so that a test can first show that the
//! way there is open; every other act departs from it at one point. It answers only what it is told, and
//! takes attempts, steps and numbers from there.
//!
//! What it cannot make up is in the file `given` ([`Given`]): a host key and a signature that hold, which the
//! test makes with a key of its own. The connection it gets is held open and never read.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};

use asya_connect_ipc::{
    AsyncWorkerEndpoint, BoundedBytes, BoundedString, BoundedVec, Error, MainCommand,
    ProtocolBytes, ReceivedExtra, ServerStream,
};
use asya_connect_ssh_wire::{
    AgentAnswer, AgentAsk, Agreed, Attempt, Binding, ChannelRefused, Exit, Extensions, FileCommand,
    FileEvent, HandshakeProblem, JobId, Limits, Lost, Method, MethodSet, Plain, Prompt, Questions,
    RemoteEntry, RemoteKind, RsaBest, SshCommand, SshEvent, Step, TerminalId, Tried, TunnelKey,
    Wanted,
};
use asya_connect_terminal_wire::TerminalOutput;

use super::{AS_IT_MUST_BE, FAILED_OTHERWISE, IT_WORKED, system};

/// What a file holds that is downloaded from this worker.
const CONTENT: &[u8] = b"hello";

/// How much more than it says [`Act::MoreThanProgress`] writes.
const UNSAID: usize = 4096;

/// How many of [`Act::ThousandQuestions`] and [`Act::ThousandHostKeys`].
const THOUSAND: usize = 1000;

/// A tunnel that the tests never open: the last number there is.
const NO_TUNNEL: TunnelKey = TunnelKey(63);

/// What a worker does wrong, by the name it was started under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Act {
    /// Nothing.
    WellBehaved,

    // Before the sign-in.
    /// Says that the connection is encrypted without having shown the host key.
    SecuredWithoutHostKey,
    /// The same after the host key was refused.
    SecuredThoughRefused,
    /// Shows the accepted host key, with a signature over another session.
    BindingOfAnotherSession,
    /// Shows a binding that holds, of a host key that is not the accepted one.
    BindingOfAnotherKey,
    /// Shows a second host key while the first one is asked about.
    HostKeyTwice,
    /// Says which RSA signatures the server takes, though nobody asked.
    RsaHashUnasked,

    // While signing in.
    /// Wants a second signature for the same step.
    SignatureTwice,
    /// Wants a signature for the step after the one that runs.
    SignatureForAnotherStep,
    /// Wants a signature where the password is tried.
    SignatureForAPassword,
    /// Says that a step that does not run has signed in.
    TriedAnotherStep,
    /// Asks questions where the password is tried.
    QuestionsForAPassword,
    /// Asks a thousand times without waiting for an answer.
    ThousandQuestions,
    /// Asks again after every answer.
    QuestionsWithoutEnd,
    /// Also says what belongs to the attempt before this one. That is no fault: it may have been on its way.
    OlderAttempt,
    /// Is gone once it has what it signs in with.
    DiesSigningIn,

    // In the session.
    /// Draws before the terminal is open.
    OutputBeforeOpened,
    /// Draws without end and reads nothing.
    OutputWithoutEnd,
    /// Wants a connection for a remote tunnel that does not exist.
    TargetWithoutTunnel,
    /// Wants the display, which no terminal was given.
    DisplayUngiven,
    /// Asks the agent, which no terminal was given.
    AgentUngiven,
    /// Has the agent sign with the second key of `given`, which is not one of the user's. It exits with
    /// whether that was refused.
    AgentForAnotherKey,
    /// Announces a thousand host keys.
    ThousandHostKeys,
    /// Announces the same host key twice.
    HostKeyAnnouncedTwice,
    /// Says something that is no message.
    Garbage,

    // Files.
    /// Answers a job that was never begun.
    UnknownJob,
    /// Says of a download that more arrived than did.
    DoneTooLong,
    /// Writes more into a downloaded file than it says.
    MoreThanProgress,
    /// Keeps a downloaded file open after it said that it is done with it.
    KeepsTheFile,
    /// Makes a reparse point of a downloaded file. On Windows only; elsewhere it exits with
    /// [`FAILED_OTHERWISE`].
    MakesAReparsePoint,
}

impl Act {
    const ALL: &'static [(&'static str, Self)] = &[
        ("ssh-well-behaved", Self::WellBehaved),
        ("ssh-secured-without-host-key", Self::SecuredWithoutHostKey),
        ("ssh-secured-though-refused", Self::SecuredThoughRefused),
        (
            "ssh-binding-of-another-session",
            Self::BindingOfAnotherSession,
        ),
        ("ssh-binding-of-another-key", Self::BindingOfAnotherKey),
        ("ssh-host-key-twice", Self::HostKeyTwice),
        ("ssh-rsa-hash-unasked", Self::RsaHashUnasked),
        ("ssh-signature-twice", Self::SignatureTwice),
        (
            "ssh-signature-for-another-step",
            Self::SignatureForAnotherStep,
        ),
        ("ssh-signature-for-a-password", Self::SignatureForAPassword),
        ("ssh-tried-another-step", Self::TriedAnotherStep),
        ("ssh-questions-for-a-password", Self::QuestionsForAPassword),
        ("ssh-thousand-questions", Self::ThousandQuestions),
        ("ssh-questions-without-end", Self::QuestionsWithoutEnd),
        ("ssh-older-attempt", Self::OlderAttempt),
        ("ssh-dies-signing-in", Self::DiesSigningIn),
        ("ssh-output-before-opened", Self::OutputBeforeOpened),
        ("ssh-output-without-end", Self::OutputWithoutEnd),
        ("ssh-target-without-tunnel", Self::TargetWithoutTunnel),
        ("ssh-display-ungiven", Self::DisplayUngiven),
        ("ssh-agent-ungiven", Self::AgentUngiven),
        ("ssh-agent-for-another-key", Self::AgentForAnotherKey),
        ("ssh-thousand-host-keys", Self::ThousandHostKeys),
        ("ssh-host-key-announced-twice", Self::HostKeyAnnouncedTwice),
        ("ssh-garbage", Self::Garbage),
        ("ssh-unknown-job", Self::UnknownJob),
        ("ssh-done-too-long", Self::DoneTooLong),
        ("ssh-more-than-progress", Self::MoreThanProgress),
        ("ssh-keeps-the-file", Self::KeepsTheFile),
        ("ssh-makes-a-reparse-point", Self::MakesAReparsePoint),
    ];

    pub(crate) fn named(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, act)| *act)
    }
}

/// A host key and the signature that proves it, as the test made them. None of it is secret.
#[derive(Debug, Default, Clone)]
struct Proof {
    /// The public key as SSH writes it.
    host_key: Vec<u8>,
    /// The identifier of a session, 20 to 64 bytes.
    session_id: Vec<u8>,
    /// The key's signature over it, as SSH writes one.
    signature: Vec<u8>,
}

/// The file `given`: up to six byte strings, each after its length (four bytes, the highest first). The
/// three of one [`Proof`], then the three of another with a key of its own. What is missing is empty.
#[derive(Debug, Default)]
struct Given {
    own: Proof,
    other: Proof,
}

impl Given {
    fn read(bytes: &[u8]) -> Self {
        let mut rest = bytes;
        let mut next = || {
            let (length, after) = rest.split_first_chunk::<4>()?;
            let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
            let (field, after) = after.split_at_checked(length)?;
            rest = after;
            Some(field.to_vec())
        };
        let mut proof = || Proof {
            host_key: next().unwrap_or_default(),
            session_id: next().unwrap_or_default(),
            signature: next().unwrap_or_default(),
        };
        Self {
            own: proof(),
            other: proof(),
        }
    }
}

/// Bytes that are too long come from a broken test: the empty ones then do not encode, and the worker says
/// so with its exit status.
fn bytes<const MAX: usize>(from: &[u8]) -> BoundedBytes<MAX> {
    BoundedBytes::copy_from(from).unwrap_or_default()
}

/// What is sent next.
enum Said {
    Event(SshEvent),
    /// Bytes that are no event.
    Garbage,
    /// The bell of this terminal, again and again.
    BellWithoutEnd(TerminalId),
}

/// The made-up session.
pub(crate) struct Session {
    act: Act,
    given: Given,
    attempt: Cell<Attempt>,
    /// The connections, held so that they stay open.
    streams: RefCell<Vec<ServerStream>>,
    /// Files that are kept though they must not be.
    files: RefCell<Vec<File>>,
    saying: RefCell<VecDeque<Said>>,
}

impl Session {
    pub(crate) fn new(act: Act, given: &[u8]) -> Self {
        Self {
            act,
            given: Given::read(given),
            attempt: Cell::new(0),
            streams: RefCell::new(Vec::new()),
            files: RefCell::new(Vec::new()),
            saying: RefCell::new(VecDeque::new()),
        }
    }

    fn say(&self, event: SshEvent) {
        self.saying.borrow_mut().push_back(Said::Event(event));
    }

    fn does(&self, act: Act) -> bool {
        self.act == act
    }

    /// Takes what belongs to SSH; the rest (liveness, the end) is the worker's.
    pub(crate) fn take(&self, command: MainCommand) -> Option<MainCommand> {
        match command {
            MainCommand::Stream { stream, .. } => self.streams.borrow_mut().push(stream),
            MainCommand::StreamEnded { .. } => {}
            MainCommand::Protocol { message, extra } => match SshCommand::decode(&message) {
                // A secret is wiped where it is dropped.
                Ok(command) => self.answer(command, extra),
                Err(_) => std::process::exit(FAILED_OTHERWISE),
            },
            other => return Some(other),
        }
        None
    }

    /// Sends what [`Self::take`] thought of.
    pub(crate) async fn speak(&self, endpoint: &mut AsyncWorkerEndpoint) -> Result<(), Error> {
        loop {
            // Not borrowed while it is sent.
            let next = self.saying.borrow_mut().pop_front();
            match next {
                None => return Ok(()),
                Some(Said::Event(event)) => endpoint.protocol(encoded(&event)).await?,
                Some(Said::Garbage) => {
                    let none = ProtocolBytes::copy_from(&[0xff; 4]).unwrap_or_default();
                    endpoint.protocol(none).await?;
                }
                Some(Said::BellWithoutEnd(terminal)) => loop {
                    endpoint.protocol(encoded(&bell(terminal))).await?;
                },
            }
        }
    }

    fn answer(&self, command: SshCommand, extra: ReceivedExtra) {
        match command {
            SshCommand::Connect(connect) => self.connect(connect.attempt),
            SshCommand::HostKey { attempt, accepted } => {
                if accepted || self.does(Act::SecuredThoughRefused) {
                    self.secured(attempt);
                } else {
                    let why = Lost::Handshake(HandshakeProblem::HostKeyRefused);
                    self.say(SshEvent::Lost { attempt, why });
                }
            }
            SshCommand::SignIn {
                attempt,
                step,
                method,
                ..
            } => self.sign_in(attempt, step, &method),
            SshCommand::Signed {
                attempt,
                step,
                signature,
            } => {
                if self.does(Act::SignatureTwice) {
                    self.say(SshEvent::SignatureWanted { attempt, step });
                } else if signature.is_some() {
                    self.signed_in(attempt, step);
                } else {
                    self.refused(attempt, step);
                }
            }
            SshCommand::Answers { attempt, step, .. } => {
                if self.does(Act::QuestionsWithoutEnd) {
                    self.ask(attempt, step);
                } else {
                    self.signed_in(attempt, step);
                }
            }
            SshCommand::AskRsaHash { attempt } => self.say(SshEvent::RsaHash {
                attempt,
                best: RsaBest::Sha512,
            }),
            SshCommand::ProveHostKey { key } => self.say(SshEvent::HostKeyProof {
                key,
                signature: None,
            }),
            SshCommand::Disconnect => self.say(SshEvent::Lost {
                attempt: self.attempt.get(),
                why: Lost::Closed,
            }),
            SshCommand::OpenTerminal { terminal, options } => {
                let given = (options.forward_agent, options.forward_x11.is_some());
                self.open_terminal(terminal, given);
            }
            SshCommand::CloseTerminal { terminal } => self.say(SshEvent::TerminalClosed {
                terminal,
                exit: Exit::Unknown,
            }),
            SshCommand::SaveOutput { terminal } => {
                // Closed before it is said to be.
                drop(extra);
                self.say(SshEvent::OutputSaved {
                    terminal,
                    result: Ok(0),
                });
            }
            SshCommand::OpenWay { stream, .. } => self.say(SshEvent::WayOpen { stream }),
            SshCommand::TunnelConnection { tunnel, .. } => self.say(SshEvent::TunnelFailed {
                tunnel,
                why: ChannelRefused::ConnectFailed,
            }),
            SshCommand::OpenRemote { tunnel, .. } => {
                self.say(SshEvent::Remote { tunnel, open: true });
            }
            SshCommand::CloseRemote { tunnel } => self.say(SshEvent::Remote {
                tunnel,
                open: false,
            }),
            SshCommand::AgentAnswer { answer, .. } if self.does(Act::AgentForAnotherKey) => {
                std::process::exit(match answer {
                    AgentAnswer::Failed => AS_IT_MUST_BE,
                    AgentAnswer::Signature(_) => IT_WORKED,
                    AgentAnswer::Keys(_) | AgentAnswer::Done => FAILED_OTHERWISE,
                })
            }
            SshCommand::Terminal { .. }
            | SshCommand::Probe { .. }
            | SshCommand::Given { .. }
            | SshCommand::AgentAnswer { .. } => {}
            SshCommand::Files(command) => self.files(command, extra),
        }
    }

    fn connect(&self, attempt: Attempt) {
        self.attempt.set(attempt);
        if self.does(Act::RsaHashUnasked) {
            let best = RsaBest::Sha1Only;
            self.say(SshEvent::RsaHash { attempt, best });
        }
        self.say(SshEvent::Server {
            attempt,
            version: Plain::new("SSH-2.0-MadeUp"),
        });
        if self.does(Act::SecuredWithoutHostKey) {
            return self.secured(attempt);
        }
        let host_key = |proof: &Proof| SshEvent::HostKey {
            attempt,
            presented: bytes(&proof.host_key),
        };
        self.say(host_key(&self.given.own));
        if self.does(Act::HostKeyTwice) {
            self.say(host_key(&self.given.other));
        }
    }

    fn secured(&self, attempt: Attempt) {
        let mut proof = if self.does(Act::BindingOfAnotherKey) {
            self.given.other.clone()
        } else {
            self.given.own.clone()
        };
        if self.does(Act::BindingOfAnotherSession)
            && let Some(last) = proof.session_id.last_mut()
        {
            *last ^= 1;
        }
        let name = BoundedString::truncating;
        self.say(SshEvent::Secured {
            attempt,
            algorithms: Agreed {
                kex: name("mlkem768x25519-sha256"),
                host_key: name("ssh-ed25519"),
                cipher: name("aes256-gcm@openssh.com"),
                mac: name(""),
            },
            binding: Binding {
                host_key: bytes(&proof.host_key),
                session_id: bytes(&proof.session_id),
                signature: bytes(&proof.signature),
            },
        });
    }

    fn sign_in(&self, attempt: Attempt, step: Step, method: &Method) {
        if self.does(Act::DiesSigningIn) && *method != Method::None {
            std::process::abort();
        }
        if self.does(Act::OlderAttempt) {
            let attempt = attempt.wrapping_sub(1);
            self.signed_in(attempt, step);
            self.say(SshEvent::Lost {
                attempt,
                why: Lost::Closed,
            });
        }
        if self.does(Act::TriedAnotherStep) {
            return self.signed_in(attempt, step.wrapping_add(1));
        }
        match method {
            Method::None => self.refused(attempt, step),
            Method::PublicKey { .. } => {
                let another = u32::from(self.does(Act::SignatureForAnotherStep));
                let step = step.wrapping_add(another);
                self.say(SshEvent::SignatureWanted { attempt, step });
            }
            Method::Password if self.does(Act::SignatureForAPassword) => {
                self.say(SshEvent::SignatureWanted { attempt, step });
            }
            Method::Password if self.does(Act::QuestionsForAPassword) => self.ask(attempt, step),
            Method::Password => self.signed_in(attempt, step),
            Method::KeyboardInteractive => {
                let times = if self.does(Act::ThousandQuestions) {
                    THOUSAND
                } else {
                    1
                };
                for _ in 0..times {
                    self.ask(attempt, step);
                }
            }
        }
    }

    fn ask(&self, attempt: Attempt, step: Step) {
        let prompt = Prompt {
            text: Plain::new("Code: "),
            shown: false,
        };
        self.say(SshEvent::Asked {
            attempt,
            step,
            questions: Questions {
                name: Plain::new(""),
                text: Plain::new(""),
                prompts: BoundedVec::new(vec![prompt]).unwrap_or_default(),
                more: false,
            },
        });
    }

    fn refused(&self, attempt: Attempt, step: Step) {
        let left = MethodSet::PUBLIC_KEY
            .with(MethodSet::PASSWORD)
            .with(MethodSet::KEYBOARD_INTERACTIVE);
        self.say(SshEvent::Tried {
            attempt,
            step,
            outcome: Tried::Refused {
                partial: false,
                left,
            },
        });
    }

    fn signed_in(&self, attempt: Attempt, step: Step) {
        self.say(SshEvent::Tried {
            attempt,
            step,
            outcome: Tried::SignedIn,
        });
        // What belongs to an older attempt, or to no step, was no sign-in.
        if attempt != self.attempt.get() {
            return;
        }
        let announced = |keys_left| SshEvent::HostKeysOffered {
            keys_left,
            key: bytes(&self.given.other.host_key),
        };
        match self.act {
            Act::TargetWithoutTunnel => self.say(SshEvent::Wants {
                request: 0,
                what: Wanted::RemoteTarget { tunnel: NO_TUNNEL },
            }),
            Act::ThousandHostKeys => (0..THOUSAND).for_each(|_| self.say(announced(1))),
            Act::HostKeyAnnouncedTwice => [1, 0].into_iter().for_each(|left| {
                self.say(announced(left));
            }),
            Act::Garbage => self.saying.borrow_mut().push_back(Said::Garbage),
            _ => {}
        }
    }

    /// `given`: whether the terminal may use the agent and the display.
    fn open_terminal(&self, terminal: TerminalId, (agent, display): (bool, bool)) {
        if self.does(Act::OutputBeforeOpened) {
            self.say(bell(terminal));
        }
        self.say(SshEvent::TerminalOpened { terminal });
        let asks = |ask| SshEvent::AgentAsked {
            request: 0,
            channel: 0,
            ask,
        };
        match self.act {
            Act::OutputWithoutEnd => {
                let without_end = Said::BellWithoutEnd(terminal);
                self.saying.borrow_mut().push_back(without_end);
            }
            // A test that gave them has not tested this.
            Act::AgentUngiven if agent => std::process::exit(FAILED_OTHERWISE),
            Act::DisplayUngiven if display => std::process::exit(FAILED_OTHERWISE),
            Act::AgentForAnotherKey if !agent => std::process::exit(FAILED_OTHERWISE),
            Act::AgentUngiven => self.say(asks(AgentAsk::List)),
            Act::AgentForAnotherKey => self.say(asks(AgentAsk::Sign {
                key: bytes(&self.given.other.host_key),
                data: bytes(b"anything"),
                flags: 0,
            })),
            Act::DisplayUngiven => self.say(SshEvent::Wants {
                request: 0,
                what: Wanted::Display {
                    big_endian: false,
                    major: 11,
                    minor: 0,
                },
            }),
            _ => {}
        }
    }

    fn files(&self, command: FileCommand, extra: ReceivedExtra) {
        let answer = match command {
            FileCommand::Open => FileEvent::Ready {
                version: 3,
                limits: Limits {
                    packet: 256 * 1024,
                    read: 32 * 1024,
                    write: 32 * 1024,
                    handles: None,
                },
                can: Extensions::default(),
                home: bytes(b"/home/tester"),
            },
            FileCommand::List { job, .. } => FileEvent::Page {
                job: self.numbered(job),
                entries: BoundedVec::new(vec![entry(b"file")]).unwrap_or_default(),
                last: true,
            },
            FileCommand::Look { job, path, .. } => {
                let name = path.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
                FileEvent::Found {
                    job: self.numbered(job),
                    entry: entry(name),
                }
            }
            FileCommand::Real { job, path } => FileEvent::RealPath {
                job: self.numbered(job),
                path,
            },
            FileCommand::Get { job, offset, .. } => return self.download(job, offset, extra),
            FileCommand::Put { job, .. } => return self.upload(job, extra),
            FileCommand::MakeFolder { job, .. }
            | FileCommand::Rename { job, .. }
            | FileCommand::Remove { job, .. }
            | FileCommand::Set { job, .. } => done(self.numbered(job), 0),
            // The one page was the last, and every transfer is over before it could be stopped.
            FileCommand::More { .. } | FileCommand::Stop { .. } => return,
        };
        self.say(SshEvent::Files(answer));
    }

    fn numbered(&self, job: JobId) -> JobId {
        let off = if self.does(Act::UnknownJob) { 1000 } else { 0 };
        JobId(job.0.wrapping_add(off))
    }

    fn download(&self, job: JobId, offset: u64, extra: ReceivedExtra) {
        let ReceivedExtra::File(mut file) = extra else {
            std::process::exit(FAILED_OTHERWISE)
        };
        let unsaid = if self.does(Act::MoreThanProgress) {
            UNSAID
        } else {
            0
        };
        let wrote = file
            .seek(SeekFrom::Start(offset))
            .and_then(|_| file.write_all(CONTENT))
            .and_then(|()| file.write_all(&vec![b'!'; unsaid]));
        if wrote.is_err() {
            std::process::exit(FAILED_OTHERWISE);
        }
        if self.does(Act::MakesAReparsePoint) && !system::make_reparse_point(&file) {
            std::process::exit(FAILED_OTHERWISE);
        }
        if self.does(Act::KeepsTheFile) {
            self.files.borrow_mut().push(file);
        } else {
            drop(file);
        }
        let content = CONTENT.len() as u64;
        self.say(SshEvent::Files(FileEvent::Progress {
            job: self.numbered(job),
            bytes: offset + content,
        }));
        let more = if self.does(Act::DoneTooLong) { 1 } else { 0 };
        self.say(SshEvent::Files(done(self.numbered(job), content + more)));
    }

    fn upload(&self, job: JobId, extra: ReceivedExtra) {
        let ReceivedExtra::File(mut file) = extra else {
            std::process::exit(FAILED_OTHERWISE)
        };
        let mut content = Vec::new();
        if file.read_to_end(&mut content).is_err() {
            std::process::exit(FAILED_OTHERWISE);
        }
        drop(file);
        self.say(SshEvent::Files(done(
            self.numbered(job),
            content.len() as u64,
        )));
    }
}

/// An event that does not encode comes from a test that gave no proof, or a broken one.
fn encoded(event: &SshEvent) -> ProtocolBytes {
    match event.encode() {
        Ok(message) => message,
        Err(_) => std::process::exit(FAILED_OTHERWISE),
    }
}

fn bell(terminal: TerminalId) -> SshEvent {
    SshEvent::Terminal {
        terminal,
        output: TerminalOutput::Bell,
    }
}

fn done(job: JobId, bytes: u64) -> FileEvent {
    FileEvent::Done {
        job,
        bytes,
        mode_refused: false,
        modified_refused: false,
        left_behind: None,
    }
}

/// A file that is as long as what is downloaded.
fn entry(name: &[u8]) -> RemoteEntry {
    RemoteEntry {
        name: bytes(name),
        kind: RemoteKind::File,
        size: Some(CONTENT.len() as u64),
        mode: Some(0o100_644),
        uid: Some(1000),
        gid: Some(1000),
        modified: Some(1_700_000_000),
        link: None,
    }
}
