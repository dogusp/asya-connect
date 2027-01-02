//! A proxy command: a program of the user's that carries a connection to a server over its standard
//! input and output, as OpenSSH's `ProxyCommand` does (`ssh_config(5)`; docs/SSH.md 6.2).
//!
//! It runs as the user, with their network, files and sign-ins, as if they had typed it: confined it could
//! do nothing. So what counts is that it is **exactly what they approved**, which the caller sees to, and
//! that nothing a server or a shared source wrote changes what runs:
//!
//! - **No shell.** The command is split into words as `crates/ssh-config` splits them, then each token is
//!   replaced inside its word, and nothing is ever split or read again. What only a shell could do is
//!   refused and said ([`ProxyCommandError::NeedsShell`]), not passed on as text.
//! - **No value becomes an option.** One that begins with `-` is refused wherever it stands
//!   (CVE-2023-51385 was of this kind), and so is an empty one, which would let what follows it begin the
//!   word.
//! - **The program is a full path before anything starts.** It is looked for in the folders of `PATH` that
//!   are full paths, never in the current one, and no token may be part of it. On Windows it ends in `.exe`
//!   or `.com`; never `.bat` or `.cmd`, whose arguments `cmd.exe` reads a second time (CVE-2024-24576).
//! - **Nobody looks for it before the approval.** Looking is part of starting ([`run_proxy`]), and reading
//!   a command ([`ProxyCommand::new`]) touches nothing. On Windows a program may not be on another computer
//!   either (`\\server\share`), as `crates/model` has it for every path: only to look at one signs in there
//!   with the user's account.
//! - **It gets nothing of ours**: three pipes and no other descriptor or handle, the environment
//!   without our own variables ([`environment`]), and the limit of open files that this process was
//!   started with. Asya Connect never puts a credential there.
//! - **It ends with its session.** When [`RunningProxy`] is dropped it has two seconds to end by itself, as
//!   its input was closed; then its whole group is asked to, and two seconds later ended (Windows: its job
//!   at once, which also holds when this process dies). On Linux and macOS a program that leaves its
//!   process group on purpose (`setsid`) gets away, as it would from a terminal.
//! - **What it says is text**: its standard error comes as short plain lines, as it may quote a server.
//!
//! What it writes to its standard output is never read here: it goes to the worker ([`Way::to`]).

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asya_connect_terminal_wire::text::plain;
use tokio::io::{AsyncRead, AsyncReadExt, join};
use tokio::sync::{Notify, oneshot, watch};

use crate::handover::Handover;
use crate::way::{ClosedAtTheEnd, Way};

#[cfg_attr(unix, path = "program/unix.rs")]
#[cfg_attr(windows, path = "program/windows.rs")]
mod system;

/// How long the program has to end by itself, and then again once it was asked to.
const GRACE: Duration = Duration::from_secs(2);

/// How many lines wait to be read; the oldest make room for new ones.
const MAX_LINES: usize = 200;

/// The longest line, in bytes. The rest of it is dropped.
const MAX_LINE_BYTES: usize = 500;

/// What a command's tokens stand for.
#[derive(Clone, Copy)]
pub struct Tokens<'a> {
    /// `%h`: the server's name or address.
    pub host: &'a str,
    /// `%n`: the host as the user wrote it. For a saved connection the same as `host`, never the
    /// connection's own name, which nobody approves.
    pub typed: &'a str,
    /// `%p`.
    pub port: u16,
    /// `%r`: the user to sign in as.
    pub user: &'a str,
    /// `%k`: the name that the host key is kept under. Without one `%k` is `typed`.
    pub alias: Option<&'a str>,
}

impl fmt::Debug for Tokens<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens").finish_non_exhaustive()
    }
}

/// Which of the [`Tokens`] an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenValue {
    /// The server's name or address (`%h`).
    Host,
    /// The host as it was written (`%n`, and `%k` without an alias).
    Typed,
    /// The user (`%r`).
    User,
    /// The name for the host key (`%k`).
    Alias,
}

impl fmt::Display for TokenValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Host | Self::Typed => "the host",
            Self::User => "the user name",
            Self::Alias => "the host key's name",
        })
    }
}

/// The program as the command names it, for the message. Its `Debug` hides it, as logs hold no paths.
#[derive(Clone, PartialEq, Eq)]
pub struct ProgramName(String);

impl ProgramName {
    /// The name, to be shown.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ProgramName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProgramName(..)")
    }
}

/// Why a proxy command cannot be run. The texts hold nothing of the command but a sign or a token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyCommandError {
    /// There is no program.
    #[error("the command is empty")]
    Empty,
    /// A quote is opened and never closed.
    #[error("a quote in the command is not closed")]
    UnclosedQuote,
    /// A line break or another control character.
    #[error("the command has a line break or another control character in it")]
    ControlCharacter,
    /// Something that only a shell understands.
    #[error(
        "Asya Connect runs the command without a shell, which {sign} needs: put a script around it"
    )]
    NeedsShell {
        /// What it was: `|`, `$`, `exec`…
        sign: &'static str,
    },
    /// A token that proxy commands do not have.
    #[error("{token} stands for nothing here: a command can have %h, %n, %p, %r, %k and %%")]
    UnknownToken {
        /// The token with its `%`.
        token: String,
    },
    /// A token in the program's own name.
    #[error("the program itself must be written out, without %h and the like")]
    TokenInProgram,
    /// A value that the program could read as an option.
    #[error("{0} looks like an option, which the program could take it for")]
    LooksLikeAnOption(TokenValue),
    /// A value that the command needs and that is not there.
    #[error("the command needs {0}, which is empty")]
    EmptyValue(TokenValue),
    /// A control character in a value.
    #[error("{0} has a control character in it")]
    ControlInValue(TokenValue),
    /// There is no such program.
    #[error("{}", not_found(.in_flatpak))]
    NotFound {
        /// The program.
        program: ProgramName,
        /// Asya Connect runs as a Flatpak, where most such programs do not exist.
        in_flatpak: bool,
    },
    /// A path that depends on the current folder.
    #[error("the program must be a name or a full path")]
    NotAFullPath {
        /// The program.
        program: ProgramName,
    },
    /// A program of another computer (Windows).
    #[error("the program is on another computer: use one of this computer")]
    OnAnotherComputer {
        /// The program.
        program: ProgramName,
    },
    /// The path is no program that this user may run.
    #[error("the file is not a program that can be run")]
    NotAProgram {
        /// The program.
        program: ProgramName,
    },
    /// A batch file (Windows).
    #[error("a batch file cannot be run safely: use a program that ends in .exe")]
    BatchFile {
        /// The program.
        program: ProgramName,
    },
    /// The system did not start it.
    #[error("the program could not be started ({kind})")]
    Start {
        /// What the system said.
        kind: io::ErrorKind,
        /// Its number for it.
        errno: Option<i32>,
    },
}

fn not_found(in_flatpak: &bool) -> &'static str {
    if *in_flatpak {
        "the program was not found: in a Flatpak, Asya Connect sees only the programs inside it"
    } else {
        "the program was not found"
    }
}

impl From<io::Error> for ProxyCommandError {
    fn from(error: io::Error) -> Self {
        Self::Start {
            kind: error.kind(),
            errno: error.raw_os_error(),
        }
    }
}

// --- The command ---------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Host,
    Typed,
    Port,
    User,
    Alias,
}

/// A part of a word. Neither this nor what it is part of has a `Debug`: a command can have a password in it.
#[derive(Clone, PartialEq, Eq)]
enum Piece {
    Text(String),
    Token(Token),
}

/// One word as it was written, without its quotes.
#[derive(Default, Clone, PartialEq, Eq)]
struct Word(Vec<Piece>);

impl Word {
    fn push(&mut self, c: char) {
        if let Some(Piece::Text(text)) = self.0.last_mut() {
            text.push(c);
        } else {
            self.0.push(Piece::Text(c.into()));
        }
    }

    fn expanded(&self, tokens: &Tokens<'_>) -> Result<String, ProxyCommandError> {
        let mut word = String::new();
        for piece in &self.0 {
            match piece {
                Piece::Text(text) => word.push_str(text),
                Piece::Token(Token::Port) => word.push_str(&tokens.port.to_string()),
                Piece::Token(Token::Host) => word.push_str(value(tokens.host, TokenValue::Host)?),
                Piece::Token(Token::Typed) => {
                    word.push_str(value(tokens.typed, TokenValue::Typed)?);
                }
                Piece::Token(Token::User) => word.push_str(value(tokens.user, TokenValue::User)?),
                Piece::Token(Token::Alias) => word.push_str(match tokens.alias {
                    Some(alias) => value(alias, TokenValue::Alias)?,
                    None => value(tokens.typed, TokenValue::Typed)?,
                }),
            }
        }
        Ok(word)
    }
}

/// A token's value, if it can be put into a word without becoming something else.
fn value(text: &str, what: TokenValue) -> Result<&str, ProxyCommandError> {
    if text.is_empty() {
        Err(ProxyCommandError::EmptyValue(what))
    } else if text.starts_with(system::OPTION_SIGNS) {
        Err(ProxyCommandError::LooksLikeAnOption(what))
    } else if text.contains(char::is_control) {
        Err(ProxyCommandError::ControlInValue(what))
    } else {
        Ok(text)
    }
}

/// A command as it was written: the program, and its arguments with their tokens.
#[derive(PartialEq, Eq)]
struct Written {
    program: String,
    arguments: Vec<Word>,
}

impl Written {
    fn read(command: &str) -> Result<Self, ProxyCommandError> {
        if command.contains(|c: char| c.is_control() && c != '\t') {
            return Err(ProxyCommandError::ControlCharacter);
        }
        let signs: Vec<char> = command.chars().collect();
        let mut words = VecDeque::new();
        let mut at = 0;
        while let Some(sign) = signs.get(at) {
            if matches!(sign, ' ' | '\t') {
                at += 1;
            } else {
                words.push_back(read_word(&signs, &mut at)?);
            }
        }
        let program = match words.pop_front().map(|word| word.0) {
            None => return Err(ProxyCommandError::Empty),
            Some(pieces) => match pieces.as_slice() {
                [] => return Err(ProxyCommandError::Empty),
                [Piece::Text(text)] => text.clone(),
                _ => return Err(ProxyCommandError::TokenInProgram),
            },
        };
        if program == "exec" {
            return Err(ProxyCommandError::NeedsShell { sign: "exec" });
        }
        if is_assignment(&program) {
            return Err(ProxyCommandError::NeedsShell { sign: "=" });
        }
        Ok(Self {
            program,
            arguments: words.into(),
        })
    }

    fn arguments(&self, tokens: &Tokens<'_>) -> Result<Vec<String>, ProxyCommandError> {
        self.arguments
            .iter()
            .map(|word| word.expanded(tokens))
            .collect()
    }
}

/// Reads the word that begins at `at`, as `argv_split` of `crates/ssh-config` does, and leaves `at` behind
/// it.
fn read_word(signs: &[char], at: &mut usize) -> Result<Word, ProxyCommandError> {
    let start = *at;
    let mut word = Word::default();
    let mut quote = None;
    while let Some(&sign) = signs.get(*at) {
        let next = signs.get(*at + 1).copied();
        match (quote, sign, next) {
            (_, '\\', Some(escaped)) if is_escaped(escaped, quote) => {
                word.push(escaped);
                *at += 1;
            }
            (None, ' ' | '\t', _) => break,
            (None, '\'' | '"', _) => quote = Some(sign),
            (Some(open), _, _) if sign == open => quote = None,
            (_, '%', Some('%')) => {
                word.push('%');
                *at += 1;
            }
            (_, '%', next) => {
                word.0.push(Piece::Token(token(next)?));
                *at += 1;
            }
            _ => {
                if let Some(sign) = shell_sign(sign, next, quote, *at == start) {
                    return Err(ProxyCommandError::NeedsShell { sign });
                }
                word.push(sign);
            }
        }
        *at += 1;
    }
    if quote.is_some() {
        return Err(ProxyCommandError::UnclosedQuote);
    }
    Ok(word)
}

/// Whether a backslash before this sign takes its meaning away. Every other backslash is one itself.
fn is_escaped(sign: char, quote: Option<char>) -> bool {
    match quote {
        Some(_) => matches!(sign, '\'' | '"' | '\\'),
        None => system::BACKSLASH_ESCAPES && matches!(sign, '\'' | '"' | '\\' | ' '),
    }
}

/// The tokens of OpenSSH's `expand_proxy_command` (`sshconnect.c`) but `%%`.
fn token(sign: Option<char>) -> Result<Token, ProxyCommandError> {
    Ok(match sign {
        Some('h') => Token::Host,
        Some('n') => Token::Typed,
        Some('p') => Token::Port,
        Some('r') => Token::User,
        Some('k') => Token::Alias,
        other => {
            let token = ['%'].into_iter().chain(other).collect();
            return Err(ProxyCommandError::UnknownToken { token });
        }
    })
}

/// What a shell would do something with, which here would only be text. Patterns (`*`) are not among them:
/// a shell leaves one that matches nothing as it is.
fn shell_sign(
    sign: char,
    next: Option<char>,
    quote: Option<char>,
    begins_word: bool,
) -> Option<&'static str> {
    if quote == Some('\'') {
        return None;
    }
    match (sign, next) {
        ('`', _) => return Some("`"),
        ('$', Some('(')) => return Some("$("),
        ('$', Some(next)) if next.is_ascii_alphanumeric() || "{_@*#?$!-".contains(next) => {
            return Some("$");
        }
        _ => {}
    }
    if quote.is_some() {
        return None;
    }
    match sign {
        '|' => Some("|"),
        '&' => Some("&"),
        ';' => Some(";"),
        '<' => Some("<"),
        '>' => Some(">"),
        '(' | ')' => Some("( )"),
        '~' if begins_word => Some("~"),
        '#' if begins_word => Some("#"),
        _ => None,
    }
}

/// `NAME=value` before a program sets a variable in a shell.
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// A command whose tokens are replaced: what will run, to the letter. Its program is as it was written and
/// was not looked for.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyCommand {
    program: String,
    arguments: Vec<OsString>,
}

/// A command can have a password in it, which is the user's own doing.
impl fmt::Debug for ProxyCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCommand").finish_non_exhaustive()
    }
}

impl ProxyCommand {
    /// Reads a command and replaces its tokens. This looks at nothing, neither on a disk nor at another
    /// computer, so it may be done before the approval; [`run_proxy`] finds the program.
    ///
    /// # Errors
    ///
    /// What is wrong with the text or with a value.
    pub fn new(command: &str, tokens: &Tokens<'_>) -> Result<Self, ProxyCommandError> {
        let written = Written::read(command)?;
        let arguments = written.arguments(tokens)?;
        Ok(Self {
            program: written.program,
            arguments: arguments.into_iter().map(OsString::from).collect(),
        })
    }

    /// What can be said of a command while it is typed: whether it can be read, without its values and
    /// without looking for the program.
    ///
    /// # Errors
    ///
    /// What is wrong with the text.
    pub fn check(command: &str) -> Result<(), ProxyCommandError> {
        Written::read(command).map(drop)
    }
}

/// What a command becomes, for the fuzz target.
#[cfg(all(feature = "fuzzing", target_os = "linux"))]
pub(crate) fn words(command: &str, tokens: &Tokens<'_>) -> Result<Vec<String>, ProxyCommandError> {
    let written = Written::read(command)?;
    let mut words = written.arguments(tokens)?;
    words.insert(0, written.program);
    Ok(words)
}

// --- The program ---------------------------------------------------------------------------------

/// The variables of this process that are for itself alone: what its start was given (the tokens to come to
/// the front, the AppImage's own) and what it set for its window. Nothing of the user's is among them, and no
/// package of ours changes a variable that would have to be put back.
const OURS: [&str; 7] = [
    "XDG_ACTIVATION_TOKEN",
    "DESKTOP_STARTUP_ID",
    "APPIMAGE",
    "APPDIR",
    "ARGV0",
    "OWD",
    "QT_WAYLAND_TEXT_INPUT_PROTOCOL",
];

/// What begins the names of all variables of our own.
const OUR_PREFIX: &str = "ASYA_CONNECT_";

/// The environment for the program: these variables without ours, and without the ones that Windows hides
/// (`=C:`), which hold the current folder of each drive.
fn environment(
    variables: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    variables
        .into_iter()
        .filter(|(name, _)| {
            // Windows does not tell capitals apart; elsewhere such a name is nobody else's either.
            let name = name.to_string_lossy().to_ascii_uppercase();
            !name.is_empty()
                && !name.starts_with('=')
                && !name.starts_with(OUR_PREFIX)
                && !OURS.contains(&name.as_str())
        })
        .collect()
}

/// How a program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramExit {
    /// By itself, with this code.
    Code(i32),
    /// By this signal (Linux and macOS).
    Signal(i32),
    /// It is over, and the system did not say how.
    Unknown,
}

/// A proxy command that was started. Dropping it ends the program (see the module).
pub struct RunningProxy {
    exit: watch::Receiver<Option<ProgramExit>>,
    lines: Arc<Lines>,
    /// Its end is the task's sign.
    _dropped: oneshot::Sender<()>,
}

impl fmt::Debug for RunningProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningProxy").finish_non_exhaustive()
    }
}

impl RunningProxy {
    /// Waits until the program has ended. Says the same again when asked again.
    pub async fn exited(&mut self) -> ProgramExit {
        exited(&mut self.exit).await
    }

    /// The next line that it wrote to its standard error, for the session's log: plain, never empty, at most
    /// 500 bytes. `None` when there will be none any more. Who reads too slowly misses the oldest.
    pub async fn next_line(&mut self) -> Option<String> {
        self.lines.next().await
    }
}

async fn exited(exit: &mut watch::Receiver<Option<ProgramExit>>) -> ProgramExit {
    match exit.wait_for(Option::is_some).await {
        Ok(exit) => exit.unwrap_or(ProgramExit::Unknown),
        Err(_) => ProgramExit::Unknown,
    }
}

/// Finds the program of a command and starts it in the folder `home`. Gives the worker's end of its input
/// and output, the way between them, to be started among the session's [`Relays`](crate::Relays), and the
/// program itself, which ends when that is dropped.
///
/// **Only after the user approved this very command.** Here the program is looked at for the first time.
/// That and starting it take a moment, in which the thread waits.
///
/// # Errors
///
/// There is no such program, or none that may be run ([`ProxyCommandError::NotFound`] and those after
/// it), or the system did not start it ([`ProxyCommandError::Start`]); nothing runs then.
///
/// # Panics
///
/// In a Tokio runtime without I/O or time; Asya Connect's have both.
pub fn run_proxy(
    command: &ProxyCommand,
    home: &Path,
) -> Result<(Handover, Way, RunningProxy), ProxyCommandError> {
    let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
    let path = std::env::var_os("PATH");
    let found = system::find(&command.program, path.as_deref())?;
    let system::Started {
        input,
        output,
        errors,
        program,
        exit,
    } = system::start(
        &found,
        &command.arguments,
        &environment(std::env::vars_os()),
        home,
    )?;
    let (handover, way) = Way::to(join(output, ClosedAtTheEnd::new(input)))?;
    let lines = Arc::new(Lines::default());
    let (alive, dropped) = oneshot::channel();
    runtime.spawn(look_after(
        program,
        exit.clone(),
        dropped,
        errors,
        lines.clone(),
    ));
    tracing::debug!("a proxy command was started");
    let running = RunningProxy {
        exit,
        lines,
        _dropped: alive,
    };
    Ok((handover, way, running))
}

/// Reads what the program says for as long as it lives, so that it never waits for a reader, and ends it once
/// nobody wants it any more. If this is dropped, with the runtime, the program is ended at once.
async fn look_after(
    program: system::Program,
    mut exit: watch::Receiver<Option<ProgramExit>>,
    dropped: oneshot::Receiver<()>,
    errors: impl AsyncRead + Unpin,
    lines: Arc<Lines>,
) {
    let ending = async {
        // Nothing is ever sent.
        let _ = dropped.await;
        let _ = tokio::time::timeout(GRACE, exited(&mut exit)).await;
        // Its helpers may be there when it is not.
        if program.ask_to_end() {
            tokio::time::sleep(GRACE).await;
        }
    };
    let reading = async {
        read_lines(errors, &lines).await;
        lines.close();
        std::future::pending().await
    };
    tokio::select! {
        () = ending => {}
        () = reading => {}
    }
    drop(program);
}

async fn read_lines(mut errors: impl AsyncRead + Unpin, lines: &Lines) {
    let mut block = [0; 4096];
    let mut line = Line::default();
    while let Ok(count @ 1..) = errors.read(&mut block).await {
        for byte in &block[..count] {
            if let Some(text) = line.take(*byte) {
                lines.push(text);
            }
        }
    }
    if let Some(text) = line.end() {
        lines.push(text);
    }
}

/// The line that is being read.
#[derive(Default)]
struct Line(Vec<u8>);

impl Line {
    /// Takes a byte, and gives the line that it ended. A carriage return ends one too: programs show their
    /// progress with it.
    fn take(&mut self, byte: u8) -> Option<String> {
        if matches!(byte, b'\n' | b'\r') {
            return self.end();
        }
        // A character more than is kept, so that none is cut in two at the end.
        if self.0.len() < MAX_LINE_BYTES + 4 {
            self.0.push(byte);
        }
        None
    }

    /// The line so far, if there is anything in it.
    fn end(&mut self) -> Option<String> {
        let mut text = plain(&String::from_utf8_lossy(&self.0), MAX_LINE_BYTES);
        self.0.clear();
        text.truncate(text.trim_end().len());
        (!text.is_empty()).then_some(text)
    }
}

/// The newest lines that nobody has read yet.
#[derive(Default)]
struct Lines {
    waiting: Mutex<Waiting>,
    news: Notify,
}

#[derive(Default)]
struct Waiting {
    lines: VecDeque<String>,
    closed: bool,
}

impl Lines {
    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, line: String) {
        let mut waiting = self.waiting();
        if waiting.lines.len() == MAX_LINES {
            waiting.lines.pop_front();
        }
        waiting.lines.push_back(line);
        drop(waiting);
        self.news.notify_one();
    }

    fn close(&self) {
        self.waiting().closed = true;
        self.news.notify_one();
    }

    async fn next(&self) -> Option<String> {
        loop {
            {
                let mut waiting = self.waiting();
                if let Some(line) = waiting.lines.pop_front() {
                    return Some(line);
                }
                if waiting.closed {
                    return None;
                }
            }
            // Kept for the one reader if it came since.
            self.news.notified().await;
        }
    }
}

#[cfg(test)]
mod tests;
