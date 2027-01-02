//! Reading the configuration files and evaluating them for one host, as OpenSSH 10.6p1 does
//! (`read_config_file_depth`, `process_config_line_depth` and `match_cfg_line` in
//! `readconf.c`; the two passes of `ssh.c`).
//!
//! Each file is read once, through the [`FileProvider`], and kept: it is parsed the first time
//! it is used, after OpenSSH's rule about who could have written it passed, and every later pass
//! (each host resolved, each jump host, the final pass) walks the parsed lines. Which lines
//! apply is decided per pass, exactly as `ssh` decides it while reading: `Host` and `Match`
//! switch the following lines on or off, an `Include` reads its files with the including
//! line's state and restores it after each file, a value set once is not replaced.
//!
//! What `ssh` decides with a command, the network or its version is not decided here
//! ([`Applies::Maybe`]): such a block's values are not taken, but a setting in it that `ssh`
//! might use and that must not be lost (a jump host, a command to connect through, a list of
//! revoked keys) is reported ([`Undecided`]), and so is one behind a later line that only such
//! a value would make apply ([`Possible`]).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use crate::expand::{TokenSet, Tokens, expand};
use crate::files::{
    Access, FileContent, FileData, FileProvider, MAX_FILES, MAX_INCLUDE_DEPTH, glob,
};
use crate::keywords::{self, Directive, LineError, MAX_HOSTS_FILES, MAX_KEY_FILES, Value};
use crate::lexer::{Args, Lexed, lex};
use crate::paths::Paths;
use crate::pattern::{Budget, OverBudget, match_hostname, match_pattern, match_pattern_list};
use crate::session::{self, Forwarding, MAX_SEND_ENV, MAX_SET_ENV_WORDS};
use crate::{ConfigError, LocalContext, NOT_CARRIED, Undecided, Unevaluated};

/// How many bytes of configuration one pass may walk, counting a file each time it is
/// included: real configurations are a few KiB; this stops a file included hundreds of
/// times from making a pass slow.
pub const MAX_PASS_BYTES: usize = 16 * 1024 * 1024;

/// How many bytes all the files of one configuration may hold together, counted before any
/// is parsed (a parsed file takes a few times its size in memory).
pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;

/// One line, checked.
#[derive(Debug, Clone)]
pub(crate) struct Line {
    /// Its number in the file, from 1.
    pub(crate) number: usize,
    /// What it says.
    pub(crate) directive: Directive,
}

/// A file, read and checked line by line.
#[derive(Debug, Clone)]
pub(crate) struct ParsedFile {
    pub(crate) lines: Vec<Line>,
    bytes: usize,
}

/// Reads a file's lines as `getline` gives them to `process_config_line_depth`.
fn parse(path: &Path, bytes: &[u8], files: &dyn FileProvider) -> Result<ParsedFile, ConfigError> {
    let mut lines = Vec::new();
    let mut raw_lines = bytes.split(|&b| b == b'\n').peekable();
    let mut number = 0;
    while let Some(raw) = raw_lines.next() {
        if raw.is_empty() && raw_lines.peek().is_none() {
            break; // the text after the last newline, when there is none
        }
        number += 1;
        // A NUL ends the line for the C string functions that read it.
        let raw = raw.split(|&b| b == 0).next().unwrap_or_default();
        let lexed = match std::str::from_utf8(raw) {
            Ok(text) => lex(text),
            Err(_) => match lex(&String::from_utf8_lossy(raw)) {
                Lexed::Nothing => Lexed::Nothing,
                _ => {
                    return Err(ConfigError::NotUtf8 {
                        path: path.to_path_buf(),
                        line: number,
                    });
                }
            },
        };
        let directive = match lexed {
            Lexed::Nothing => continue,
            Lexed::Error(reason) => Directive::Error(reason),
            Lexed::Line {
                keyword,
                rest,
                args,
            } => keywords::directive(&keyword, &rest, args, files),
        };
        if let Directive::Error(reason) = directive {
            return Err(syntax(path, number, reason));
        }
        lines.push(Line { number, directive });
    }
    Ok(ParsedFile {
        lines,
        bytes: bytes.len(),
    })
}

pub(crate) fn syntax(path: &Path, line: usize, reason: impl Into<LineError>) -> ConfigError {
    let reason = reason.into();
    ConfigError::Syntax {
        path: path.to_path_buf(),
        line,
        reason: reason.message,
        value: reason.value,
    }
}

fn too_complex(_: OverBudget) -> ConfigError {
    ConfigError::TooComplex
}

/// What a file's content has become.
#[derive(Clone)]
enum Content {
    /// Read, not parsed yet.
    Raw(Arc<[u8]>),
    Parsed(Arc<ParsedFile>),
    Refused(Arc<ConfigError>),
}

/// A file as remembered: absent, read (with who could have written it), or refused; kept so it is
/// not read again.
#[derive(Clone)]
enum Cached {
    Missing,
    File { access: Access, content: Content },
    Failed(Arc<ConfigError>),
}

/// The files of one configuration, each read once.
pub(crate) struct Files {
    provider: Arc<dyn FileProvider>,
    /// Whether the files are the user's own (`~/.ssh/config`, the system's): only those follow
    /// OpenSSH's rule about who could have written them and quietly skip an `Include` that matches
    /// nothing.
    trusted: bool,
    cache: Mutex<FileCache>,
}

#[derive(Default)]
struct FileCache {
    files: BTreeMap<PathBuf, Cached>,
    bytes: usize,
    /// `Include` patterns already matched, with what they found: like the files, the folders
    /// are looked at once, so every pass sees the same configuration.
    globs: BTreeMap<String, Result<Arc<[PathBuf]>, Arc<ConfigError>>>,
}

/// How many `Include` patterns are remembered; past that (patterns with `%h` for thousands
/// of hosts) they are matched again each time.
const MAX_GLOBS: usize = 1024;

impl fmt::Debug for Files {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("Files")
            .field("trusted", &self.trusted)
            .field("read", &cache.files.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl Files {
    pub(crate) fn new(provider: Arc<dyn FileProvider>, trusted: bool) -> Self {
        Self {
            provider,
            trusted,
            cache: Mutex::new(FileCache::default()),
        }
    }

    pub(crate) fn provider(&self) -> &dyn FileProvider {
        self.provider.as_ref()
    }

    pub(crate) fn trusted(&self) -> bool {
        self.trusted
    }

    /// The files an `Include` pattern names (`glob(3)`), each pattern matched once.
    pub(crate) fn glob(
        &self,
        pattern: &str,
        local: &LocalContext,
    ) -> Result<Arc<[PathBuf]>, ConfigError> {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(found) = cache.globs.get(pattern) {
            return found.clone().map_err(|error| error.duplicate());
        }
        let found =
            glob(self.provider(), &local.paths, pattern, &local.include_home).map(Arc::from);
        if cache.globs.len() < MAX_GLOBS {
            cache.globs.insert(
                pattern.to_owned(),
                found
                    .as_ref()
                    .map(Arc::clone)
                    .map_err(|error| Arc::new(error.duplicate())),
            );
        }
        found
    }

    /// Keeps text that did not come from a file (an imported text) under a name that is not
    /// a path, so no `Include` can reach it.
    pub(crate) fn insert_text(&self, name: &Path, text: &[u8]) -> Result<(), ConfigError> {
        if u64::try_from(text.len()).map_or(true, |len| len > crate::files::MAX_FILE_SIZE) {
            return Err(ConfigError::TooLarge(name.to_path_buf()));
        }
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        cache.bytes = text.len();
        cache.files.insert(
            name.to_path_buf(),
            Cached::File {
                access: Access::Judged { safe: true },
                content: Content::Raw(Arc::from(text)),
            },
        );
        Ok(())
    }

    /// The file at `path`, read the first time it is asked for and parsed the first time it
    /// is used. With `check` (the user id), OpenSSH's rule about who could have written it is
    /// applied first ([`Access::is_allowed`]), before the content is looked at. `None` when nothing
    /// is there.
    pub(crate) fn get(
        &self,
        path: &Path,
        check: Option<u32>,
    ) -> Result<Option<Arc<ParsedFile>>, ConfigError> {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if !cache.files.contains_key(path) {
            if cache.files.len() >= MAX_FILES {
                return Err(ConfigError::TooManyFiles);
            }
            let cached = match self.provider.read(path) {
                Ok(None) => Cached::Missing,
                Ok(Some(FileData { content, access })) => {
                    let bytes: Arc<[u8]> = match content {
                        FileContent::Text(bytes) => Arc::from(bytes),
                        // `fopen` opens a directory and `getline` then fails: no lines.
                        FileContent::Directory => Arc::from(Vec::new()),
                    };
                    cache.bytes = cache.bytes.saturating_add(bytes.len());
                    if cache.bytes > MAX_CONFIG_BYTES {
                        Cached::Failed(Arc::new(ConfigError::TooMuchInput))
                    } else {
                        Cached::File {
                            access,
                            content: Content::Raw(bytes),
                        }
                    }
                }
                Err(error) => Cached::Failed(Arc::new(error)),
            };
            cache.files.insert(path.to_path_buf(), cached);
        }
        let Some(cached) = cache.files.get_mut(path) else {
            return Ok(None);
        };
        match cached {
            Cached::Missing => Ok(None),
            Cached::Failed(error) => Err(error.duplicate()),
            Cached::File { access, content } => {
                if let Some(uid) = check
                    && !access.is_allowed(uid)
                {
                    return Err(ConfigError::BadOwnerOrMode(path.to_path_buf()));
                }
                if let Content::Raw(bytes) = content {
                    *content = match parse(path, bytes, self.provider()) {
                        Ok(parsed) => Content::Parsed(Arc::new(parsed)),
                        Err(error) => Content::Refused(Arc::new(error)),
                    };
                }
                match content {
                    Content::Parsed(parsed) => Ok(Some(Arc::clone(parsed))),
                    Content::Refused(error) => Err(error.duplicate()),
                    Content::Raw(_) => Ok(None),
                }
            }
        }
    }
}

/// A top-level file and how `ssh` reads it.
#[derive(Debug, Clone)]
pub(crate) struct TopFile {
    pub(crate) path: PathBuf,
    /// `SSHCONF_USERCONF`: a user's file (`~` and relative `Include`s under `~/.ssh`).
    pub(crate) user: bool,
    /// `SSHCONF_CHECKPERM`: the rule about who could have written it applies.
    pub(crate) check: bool,
}

/// The flags a file is read with (`SSHCONF_*`).
#[derive(Debug, Clone, Copy)]
struct Flags {
    user: bool,
    check: bool,
    /// Whether the line that included the file applies: no line of the file applies more than
    /// that (`SSHCONF_NEVERMATCH`).
    outer: Applies,
}

/// Whether the lines after a `Host` or `Match` apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applies {
    No,
    /// `ssh` may say yes or no: it hangs on this criterion, which is not evaluated here.
    Maybe(&'static str),
    Yes,
}

impl Applies {
    /// Both have to apply.
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::Maybe(criterion), _) | (_, Self::Maybe(criterion)) => Self::Maybe(criterion),
            (Self::Yes, Self::Yes) => Self::Yes,
        }
    }
}

impl From<bool> for Applies {
    fn from(applies: bool) -> Self {
        if applies { Self::Yes } else { Self::No }
    }
}

/// How many values [`Possible`] tries against a later line.
const MAX_POSSIBLE: usize = 16;

/// The values a setting would have if blocks that were not decided applied, each with the
/// criterion it hangs on. A later line that only matches one of them is not decided either.
#[derive(Debug, Default)]
struct Possible {
    values: Vec<(String, &'static str)>,
    /// It may have any value: there were too many, or one cannot be told.
    any: Option<&'static str>,
}

impl Possible {
    fn add(&mut self, value: String, criterion: &'static str) {
        if self.values.iter().any(|(known, _)| *known == value) {
            return;
        }
        if self.values.len() < MAX_POSSIBLE {
            self.values.push((value, criterion));
        } else {
            self.any.get_or_insert(criterion);
        }
    }

    /// The criterion behind the first value that `test` takes.
    fn find(
        &self,
        mut test: impl FnMut(&str) -> Result<bool, ConfigError>,
    ) -> Result<Option<&'static str>, ConfigError> {
        for (value, criterion) in &self.values {
            if test(value)? {
                return Ok(Some(*criterion));
            }
        }
        Ok(self.any)
    }
}

/// One criterion of a `Match` line about `value`: `state` stays when it holds, hangs on a
/// possible value when only that makes it hold, and is no otherwise.
fn criterion(
    state: &mut Applies,
    negate: bool,
    value: &str,
    possible: &Possible,
    budget: &mut Budget,
    test: impl Fn(&str, &mut Budget) -> Result<bool, OverBudget>,
) -> Result<(), ConfigError> {
    let mut holds = |value: &str| -> Result<bool, ConfigError> {
        Ok(test(value, budget).map_err(too_complex)? != negate)
    };
    if holds(value)? || *state == Applies::No {
        // A line that failed already stays as it is.
        return Ok(());
    }
    *state = match possible.find(holds)? {
        Some(criterion) => state.and(Applies::Maybe(criterion)),
        None => Applies::No,
    };
    Ok(())
}

/// The name of a criterion that is not evaluated, if `name` is one.
fn not_evaluated(name: &str) -> Option<&'static str> {
    ["localnetwork", "version", "exec"]
        .into_iter()
        .find(|known| *known == name)
}

/// Where `ProxyJump` stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JumpHost {
    /// `ProxyJump none`.
    None,
    /// Hops, as written (empty when given as `ssh -J` gives them); `last` is the last hop's
    /// host (`%j`).
    Hops { value: String, last: String },
}

/// What the passes collected (`Options` in `readconf.h`, for the keywords this crate
/// carries). No `Debug`: a command, a variable or a path in it can hold a secret.
#[derive(Clone, Default)]
pub(crate) struct Options {
    pub(crate) host_name: Option<String>,
    pub(crate) user: Option<String>,
    pub(crate) port: Option<u16>,
    pub(crate) host_key_alias: Option<String>,
    pub(crate) proxy_command: Option<String>,
    pub(crate) jump_host: Option<JumpHost>,
    /// `IdentityFile`s with whether a user's file set them (`identity_file_userprovided`).
    pub(crate) identity_files: Vec<(String, bool)>,
    pub(crate) certificate_files: Vec<(String, bool)>,
    pub(crate) user_known_hosts_files: Option<Vec<String>>,
    pub(crate) global_known_hosts_files: Option<Vec<String>>,
    pub(crate) revoked_host_keys: Option<Vec<String>>,
    pub(crate) strict_host_key_checking: Option<String>,
    pub(crate) host_key_algorithms: Option<String>,
    pub(crate) ca_signature_algorithms: Option<String>,
    pub(crate) tag: Option<String>,
    pub(crate) ignore_unknown: Option<String>,
    pub(crate) session_type: Option<String>,
    pub(crate) canonicalize_host_name: Option<String>,
    /// `CanonicalDomains` (`none` as written).
    pub(crate) canonical_domains: Option<Vec<String>>,
    /// `ServerAliveInterval` in seconds.
    pub(crate) server_alive_interval: Option<u32>,
    /// `ServerAliveInterval none` was read: no keep-alive unless a later line sets one, as `ssh`
    /// keeps `none` and "not set" alike.
    pub(crate) server_alive_none: bool,
    pub(crate) server_alive_count_max: Option<u32>,
    pub(crate) identity_agent: Option<String>,
    /// The path of a `ForwardAgent` line, if one had one.
    pub(crate) forward_agent: Option<String>,
    /// What the first `ForwardAgent` says; a path says yes.
    pub(crate) forwards_agent: Option<bool>,
    /// The words of the first `SetEnv`, [`MAX_SET_ENV_WORDS`] at most.
    pub(crate) set_env: Option<Vec<String>>,
    /// The words of every `SendEnv`, in order, [`MAX_SEND_ENV`] at most.
    pub(crate) send_env: Vec<String>,
    /// The forwardings that are followed, and the others as they are written.
    pub(crate) forwardings: Vec<Forwarding>,
    pub(crate) left_forwardings: Vec<(&'static str, String)>,
    /// What the first line of each keyword of [`NOT_CARRIED`] says, where that is one text.
    texts: BTreeMap<&'static str, String>,
    /// Other known keywords set by an applying line.
    pub(crate) set: BTreeSet<&'static str>,
    /// Unknown and unsupported keywords on applying lines.
    pub(crate) unknown: BTreeSet<String>,
    /// `Match` criteria not evaluated, and `Include`s not read, in the order met.
    pub(crate) unevaluated: Vec<Unevaluated>,
    /// Settings that must not be lost in blocks that were not decided, one per keyword.
    pub(crate) undecided: Vec<Undecided>,
    /// The same as `unevaluated`, for finding repeats.
    seen: BTreeSet<(String, String)>,
}

impl Options {
    /// What a keyword of [`NOT_CARRIED`] was set to; for a flag `yes`, `no`, `true` or `false`.
    pub(crate) fn text(&self, keyword: &str) -> Option<&str> {
        self.texts.get(keyword).map(String::as_str)
    }

    /// Reports something not evaluated, once.
    pub(crate) fn unevaluated(&mut self, criterion: &str, argument: &str) {
        if self
            .seen
            .insert((criterion.to_owned(), argument.to_owned()))
        {
            self.unevaluated.push(Unevaluated {
                criterion: criterion.to_owned(),
                argument: argument.to_owned(),
            });
        }
    }

    /// Reports a setting of a block that was not decided, once per keyword.
    fn undecided(&mut self, keyword: &'static str, criterion: &'static str) {
        if self.undecided.iter().all(|item| item.keyword != keyword) {
            self.undecided.push(Undecided { keyword, criterion });
        }
    }
}

/// One host being resolved: the query and what the passes collect.
pub(crate) struct Resolution<'a> {
    files: &'a Files,
    local: &'a LocalContext,
    budget: &'a mut Budget,
    /// The host the passes match `Host` lines against (`host` in `ssh.c`).
    host: String,
    /// The host as queried (`%n`, `Match originalhost`).
    original_host: String,
    final_pass: bool,
    /// `Match final` was seen.
    pub(crate) want_final_pass: bool,
    pub(crate) options: Options,
    /// Other names the host may have, as undecided blocks and `CanonicalizeHostname` give them.
    possible_hosts: Possible,
    possible_users: Possible,
    possible_tags: Possible,
    possible_sessions: Possible,
    visits: usize,
    bytes: usize,
}

impl<'a> Resolution<'a> {
    /// A resolution of `host`, with the user and port given as `-l` and `-p` would give
    /// them, and, for a hop after the first of a chain, the last of the hops before it as
    /// `ssh -J` gives it (its own `ProxyJump` and `ProxyCommand` then do not apply).
    pub(crate) fn new(
        files: &'a Files,
        local: &'a LocalContext,
        budget: &'a mut Budget,
        host: &str,
        user: Option<&str>,
        port: Option<u16>,
        jump_given: Option<&str>,
    ) -> Self {
        let mut options = Options {
            user: user.map(str::to_owned),
            port,
            ..Options::default()
        };
        if let Some(last) = jump_given {
            options.jump_host = Some(JumpHost::Hops {
                value: String::new(),
                last: last.to_owned(),
            });
            options.proxy_command = Some("none".to_owned());
        }
        Self {
            files,
            local,
            budget,
            host: host.to_owned(),
            original_host: host.to_owned(),
            final_pass: false,
            want_final_pass: false,
            options,
            possible_hosts: Possible::default(),
            possible_users: Possible::default(),
            possible_tags: Possible::default(),
            possible_sessions: Possible::default(),
            visits: 0,
            bytes: 0,
        }
    }

    /// One pass over the top-level files.
    pub(crate) fn pass(&mut self, tops: &[TopFile]) -> Result<(), ConfigError> {
        self.visits = 0;
        self.bytes = 0;
        for top in tops {
            let mut active = Applies::Yes;
            let flags = Flags {
                user: top.user,
                check: top.check,
                outer: Applies::Yes,
            };
            self.read_file(&top.path, flags, &mut active, 0)?;
        }
        Ok(())
    }

    /// The final pass (`Match final`, `CanonicalizeHostname`): the host name settled, the
    /// files read again with `Host` lines matched against it. With `canonicalize`, `ssh` might
    /// have settled on the name in one of the `CanonicalDomains` instead.
    pub(crate) fn final_pass(
        &mut self,
        tops: &[TopFile],
        host: &str,
        canonicalize: bool,
    ) -> Result<(), ConfigError> {
        const CANONICAL: &str = "canonicalizehostname";
        // `ssh` looks no address up.
        if canonicalize && host.parse::<std::net::IpAddr>().is_err() {
            if let Some((_, criterion)) = self.possible_hosts.values.first() {
                // One of those names, in any of the domains.
                self.possible_hosts.any.get_or_insert(*criterion);
            }
            let domains = self.options.canonical_domains.clone().unwrap_or_default();
            for domain in domains {
                if !domain.eq_ignore_ascii_case("none") {
                    let name = crate::normalise_host(&format!("{host}.{domain}"));
                    self.possible_hosts.add(name, CANONICAL);
                }
            }
        }
        self.host = host.to_owned();
        self.options.host_name = Some(host.to_owned());
        self.final_pass = true;
        self.pass(tops)
    }

    /// `read_config_file_depth`. `Ok(false)` when the file is not there.
    fn read_file(
        &mut self,
        path: &Path,
        flags: Flags,
        active: &mut Applies,
        depth: usize,
    ) -> Result<bool, ConfigError> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(ConfigError::IncludeTooDeep);
        }
        let check = (flags.check && self.files.trusted()).then_some(self.local.uid);
        let Some(file) = self.files.get(path, check)? else {
            return Ok(false);
        };
        self.bytes = self.bytes.saturating_add(file.bytes);
        if self.bytes > MAX_PASS_BYTES {
            return Err(ConfigError::TooMuchInput);
        }
        self.budget.walk(file.lines.len() + file.bytes / 16)?;
        for line in &file.lines {
            self.line(path, line, flags, active, depth)?;
        }
        Ok(true)
    }

    fn line(
        &mut self,
        path: &Path,
        line: &Line,
        flags: Flags,
        active: &mut Applies,
        depth: usize,
    ) -> Result<(), ConfigError> {
        let error = |reason: LineError| syntax(path, line.number, reason);
        match &line.directive {
            Directive::Host(patterns) => {
                let empty = || error("keyword host empty argument".into());
                if flags.outer == Applies::No {
                    if patterns.first().is_some_and(str::is_empty) {
                        return Err(empty());
                    }
                    *active = Applies::No;
                    return Ok(());
                }
                let budget = &mut *self.budget;
                let mut holds = |host: &str| host_line(patterns, host, budget, &empty);
                let value = if holds(&self.host)? {
                    Applies::Yes
                } else if self.final_pass {
                    // The final pass matches the settled name, which may be another one.
                    self.possible_hosts
                        .find(holds)?
                        .map_or(Applies::No, Applies::Maybe)
                } else {
                    Applies::No
                };
                *active = flags.outer.and(value);
            }
            Directive::Match(args) => {
                let value = self.match_line(path, line.number, args)?;
                *active = flags.outer.and(value);
            }
            Directive::Include(args) => {
                self.include(path, line.number, args, flags, active, depth)?;
            }
            Directive::Set {
                keyword: "refuseconnection",
                value: Value::List(words),
            } => {
                if *active == Applies::Yes {
                    let message = words.first().unwrap_or_default().to_owned();
                    return Err(ConfigError::RefuseConnection(Some(crate::excerpt(
                        &message,
                    ))));
                }
                if words.len() > 1 {
                    return Err(error(
                        "keyword refuseconnection extra arguments at end of line".into(),
                    ));
                }
            }
            Directive::Set { keyword, value } => match *active {
                Applies::Yes => self.set(keyword, value, flags).map_err(error)?,
                Applies::Maybe(criterion) => self.may_set(keyword, value, criterion),
                Applies::No => {}
            },
            Directive::Ignored => {}
            Directive::Unsupported(keyword) => {
                if *active == Applies::Yes {
                    self.options.unknown.insert((*keyword).to_owned());
                }
            }
            Directive::Unknown(keyword) => {
                if *active == Applies::Yes {
                    let ignored = match self.options.ignore_unknown.as_deref() {
                        Some(list) => {
                            match_pattern_list(keyword, list, true, self.budget)
                                .map_err(too_complex)?
                                == 1
                        }
                        None => false,
                    };
                    if !ignored {
                        self.options.unknown.insert(keyword.clone());
                    }
                }
            }
            Directive::Error(reason) => return Err(error(reason.clone())),
        }
        Ok(())
    }

    /// A value on an applying line: kept if none was set before (lists as OpenSSH keeps
    /// them).
    fn set(&mut self, keyword: &'static str, value: &Value, flags: Flags) -> Result<(), LineError> {
        let options = &mut self.options;
        if let Value::Text(text) = value
            && NOT_CARRIED.contains(&keyword)
        {
            options.texts.entry(keyword).or_insert_with(|| text.clone());
        }
        let first = |slot: &mut Option<String>| {
            if let (None, Value::Text(text)) = (&slot, value) {
                *slot = Some(text.clone());
            }
        };
        match keyword {
            "hostname" => first(&mut options.host_name),
            "user" => first(&mut options.user),
            "hostkeyalias" => first(&mut options.host_key_alias),
            "stricthostkeychecking" => first(&mut options.strict_host_key_checking),
            "hostkeyalgorithms" => first(&mut options.host_key_algorithms),
            "casignaturealgorithms" => first(&mut options.ca_signature_algorithms),
            "tag" => first(&mut options.tag),
            "ignoreunknown" => first(&mut options.ignore_unknown),
            "sessiontype" => {
                first(&mut options.session_type);
                options.set.insert(keyword);
            }
            "canonicalizehostname" => {
                first(&mut options.canonicalize_host_name);
                options.set.insert(keyword);
            }
            "canonicaldomains" => {
                if let (None, Value::List(domains)) = (&options.canonical_domains, value) {
                    options.canonical_domains = Some(domains.to_vec());
                }
                options.set.insert(keyword);
            }
            "serveraliveinterval" => match value {
                Value::Number(Some(seconds)) => {
                    options.server_alive_interval.get_or_insert(*seconds);
                }
                _ => options.server_alive_none = true,
            },
            "serveralivecountmax" => {
                if let Value::Number(Some(count)) = value {
                    options.server_alive_count_max.get_or_insert(*count);
                }
            }
            "port" => {
                if let (None, Value::Port(port)) = (options.port, value) {
                    options.port = Some(*port);
                }
            }
            "identityagent" => {
                first(&mut options.identity_agent);
                options.set.insert(keyword);
            }
            "forwardagent" => {
                first(&mut options.forward_agent);
                let says = !matches!(value, Value::Flag(false));
                options.forwards_agent.get_or_insert(says);
                options.set.insert(keyword);
            }
            "setenv" => {
                if let (None, Value::List(words)) = (&options.set_env, value) {
                    let words = words.iter().take(MAX_SET_ENV_WORDS);
                    options.set_env = Some(words.map(str::to_owned).collect());
                }
                options.set.insert(keyword);
            }
            "sendenv" => {
                if let Value::List(words) = value {
                    let room = MAX_SEND_ENV.saturating_sub(options.send_env.len());
                    let words = words.iter().take(room);
                    options.send_env.extend(words.map(str::to_owned));
                }
                options.set.insert(keyword);
            }
            "localforward" | "remoteforward" | "dynamicforward" => {
                if let Value::Forward(line) = value {
                    session::keep(options, keyword, line);
                }
                options.set.insert(keyword);
            }
            "proxycommand" => first(&mut options.proxy_command),
            "proxyjump" => match value {
                Value::Jump(None) => {
                    if options.jump_host.is_none() {
                        options.jump_host = Some(JumpHost::None);
                    }
                }
                Value::Jump(Some(hops)) => {
                    // `parse_jump`: only when neither a command nor a jump was set first.
                    if options.proxy_command.is_none() && options.jump_host.is_none() {
                        let parsed = crate::jump::parse_jump(hops, self.files.provider())
                            .map_err(|_| LineError::quoting("Invalid ProxyJump", hops))?;
                        let last = parsed
                            .and_then(|hops| hops.last().map(|hop| hop.host.clone()))
                            .unwrap_or_default();
                        options.jump_host = Some(JumpHost::Hops {
                            value: hops.clone(),
                            last,
                        });
                        options.proxy_command = Some("none".to_owned());
                    }
                }
                _ => {}
            },
            "identityfile" | "certificatefile" => {
                let (list, what) = if keyword == "identityfile" {
                    (&mut options.identity_files, "identity")
                } else {
                    (&mut options.certificate_files, "certificate")
                };
                if list.len() >= MAX_KEY_FILES {
                    return Err(
                        format!("Too many {what} files specified (max {MAX_KEY_FILES}).").into(),
                    );
                }
                if let Value::Text(path) = value {
                    let item = (path.clone(), flags.user);
                    if !list.contains(&item) {
                        list.push(item);
                    }
                }
            }
            "userknownhostsfile" | "globalknownhostsfile" | "revokedhostkeys" => {
                let slot = match keyword {
                    "userknownhostsfile" => &mut options.user_known_hosts_files,
                    "globalknownhostsfile" => &mut options.global_known_hosts_files,
                    _ => &mut options.revoked_host_keys,
                };
                if let (None, Value::List(paths)) = (&slot, value) {
                    if keyword != "revokedhostkeys" && paths.len() > MAX_HOSTS_FILES {
                        return Err(format!("too many {keyword} files.").into());
                    }
                    *slot = Some(paths.to_vec());
                }
            }
            _ => {
                options.set.insert(keyword);
            }
        }
        Ok(())
    }

    /// A value on a line that may apply. It is not taken; one that `ssh` would take here and that
    /// must not be lost is reported, also when a later line sets another (which of the two is
    /// meant cannot be told), and one that later lines are matched against is remembered.
    fn may_set(&mut self, keyword: &'static str, value: &Value, criterion: &'static str) {
        let options = &mut self.options;
        match (keyword, value) {
            ("proxyjump", Value::Jump(Some(_)))
                if options.proxy_command.is_none() && options.jump_host.is_none() =>
            {
                options.undecided(keyword, criterion);
            }
            ("proxycommand", Value::Text(command))
                if options.proxy_command.is_none() && !command.eq_ignore_ascii_case("none") =>
            {
                options.undecided(keyword, criterion);
            }
            ("revokedhostkeys", Value::List(files))
                if options.revoked_host_keys.is_none()
                    && files
                        .first()
                        .is_some_and(|first| !first.eq_ignore_ascii_case("none")) =>
            {
                options.undecided(keyword, criterion);
            }
            // The name `ssh` would look up decides which blocks apply.
            ("canonicalizehostname", Value::Text(value))
                if options.canonicalize_host_name.is_none()
                    && !matches!(value.as_str(), "no" | "false") =>
            {
                options.undecided(keyword, criterion);
            }
            ("canonicaldomains", _) if options.canonical_domains.is_none() => {
                options.undecided(keyword, criterion);
            }
            ("hostname", Value::Text(name)) if options.host_name.is_none() => {
                let mut tokens = Tokens::default();
                tokens.remote_host.clone_from(&self.host);
                match expand(name, TokenSet::HostName, &tokens, &|_| None) {
                    Ok(name) => self
                        .possible_hosts
                        .add(crate::normalise_host(&name), criterion),
                    Err(_) => {
                        self.possible_hosts.any.get_or_insert(criterion);
                    }
                }
            }
            ("user", Value::Text(user)) if options.user.is_none() => {
                self.possible_users.add(user.clone(), criterion);
            }
            ("tag", Value::Text(tag)) if options.tag.is_none() => {
                self.possible_tags.add(tag.clone(), criterion);
            }
            ("sessiontype", Value::Text(kind)) if options.session_type.is_none() => {
                self.possible_sessions
                    .add(session_type(Some(kind)).to_owned(), criterion);
            }
            _ => {}
        }
    }

    /// The tokens of `expand_match_exec_or_include_path`, as the pass stands.
    fn path_tokens(&self) -> Result<Tokens, ConfigError> {
        let host = self.match_host()?;
        let port = self.options.port.unwrap_or(crate::DEFAULT_PORT).to_string();
        let ruser = self
            .options
            .user
            .clone()
            .unwrap_or_else(|| self.local.user.clone());
        let jump_host = match &self.options.jump_host {
            Some(JumpHost::Hops { last, .. }) => last.clone(),
            Some(JumpHost::None) | None => String::new(),
        };
        let mut tokens = self.local.tokens(&self.original_host);
        tokens.port = port;
        tokens.key_alias = self
            .options
            .host_key_alias
            .clone()
            .unwrap_or_else(|| host.clone());
        tokens.remote_host = host;
        tokens.remote_user = ruser;
        tokens.jump_host = jump_host;
        tokens.hash = crate::connection_hash(&tokens);
        Ok(tokens)
    }

    /// The host `Match` and the path tokens see: in the final pass the settled name, else
    /// `HostName` with `%h` expanded, else the host as queried.
    fn match_host(&self) -> Result<String, ConfigError> {
        match (&self.options.host_name, self.final_pass) {
            (Some(name), true) => Ok(name.clone()),
            (Some(name), false) => {
                let mut tokens = Tokens::default();
                tokens.remote_host.clone_from(&self.host);
                expand(name, TokenSet::HostName, &tokens, &|_| None)
            }
            (None, _) => Ok(self.host.clone()),
        }
    }

    /// `match_cfg_line`: whether the block applies.
    #[allow(
        clippy::too_many_lines,
        reason = "one arm per criterion, in the order of readconf.c"
    )]
    fn match_line(
        &mut self,
        path: &Path,
        number: usize,
        args: &Args,
    ) -> Result<Applies, ConfigError> {
        let error = |reason: LineError| syntax(path, number, reason);
        let host = self.match_host()?;
        let ruser = self
            .options
            .user
            .clone()
            .unwrap_or_else(|| self.local.user.clone());
        let known = Possible::default();
        let mut state = Applies::Yes;
        let mut attributes = 0usize;
        let mut index = 0;
        while let Some(token) = args.get(index) {
            index += 1;
            if token.starts_with('#') {
                break;
            }
            let (negate, attribute) = match token.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, token),
            };
            if attribute.eq_ignore_ascii_case("all") {
                let next = args.get(index);
                if attributes > 1
                    || next.is_some_and(|arg| !arg.is_empty() && !arg.starts_with('#'))
                {
                    return Err(error(LineError::quoting(
                        "a criterion cannot be combined with other Match attributes",
                        token,
                    )));
                }
                match next {
                    Some(arg) if arg.starts_with('#') => index = args.len(),
                    Some(_) => index += 1,
                    None => {}
                }
                if index < args.len() {
                    return Err(error("keyword match extra arguments at end of line".into()));
                }
                return Ok(state.and(Applies::from(!negate)));
            }
            attributes += 1;
            if attribute.eq_ignore_ascii_case("canonical")
                || attribute.eq_ignore_ascii_case("final")
            {
                if attribute.eq_ignore_ascii_case("final") && !self.final_pass {
                    self.want_final_pass |= !negate;
                }
                state = state.and(Applies::from(self.final_pass != negate));
                continue;
            }
            const WITH_EQUALS: &[&str] = &[
                "host",
                "originalhost",
                "user",
                "localuser",
                "localnetwork",
                "version",
                "tagged",
                "command",
                "exec",
            ];
            let split = attribute.find('=').and_then(|at| {
                let name = &attribute[..at];
                WITH_EQUALS
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(name))
                    .then(|| (name, &attribute[at + 1..]))
            });
            let (name, argument) = match split {
                Some((name, argument)) => (name, argument),
                None => {
                    let Some(argument) = args.get(index) else {
                        return Err(error(LineError::quoting(
                            "missing argument for a Match criterion",
                            token,
                        )));
                    };
                    index += 1;
                    (attribute, argument)
                }
            };
            let name = name.to_ascii_lowercase();
            let empty_allowed = name == "tagged" || name == "command";
            if (argument.is_empty() && !empty_allowed) || argument.starts_with('#') {
                return Err(error(LineError::quoting(
                    "Missing Match criteria for",
                    &name,
                )));
            }
            let budget = &mut *self.budget;
            match name.as_str() {
                "host" => criterion(
                    &mut state,
                    negate,
                    &host,
                    &self.possible_hosts,
                    budget,
                    |host, budget| Ok(match_hostname(host, argument, budget)? == 1),
                )?,
                "originalhost" => criterion(
                    &mut state,
                    negate,
                    &self.original_host,
                    &known,
                    budget,
                    |host, budget| Ok(match_hostname(host, argument, budget)? == 1),
                )?,
                "user" => criterion(
                    &mut state,
                    negate,
                    &ruser,
                    &self.possible_users,
                    budget,
                    |user, budget| Ok(match_pattern_list(user, argument, false, budget)? == 1),
                )?,
                "localuser" => criterion(
                    &mut state,
                    negate,
                    &self.local.user,
                    &known,
                    budget,
                    |user, budget| Ok(match_pattern_list(user, argument, false, budget)? == 1),
                )?,
                "tagged" | "command" => {
                    let (value, possible) = if name == "tagged" {
                        (
                            self.options.tag.as_deref().unwrap_or_default(),
                            &self.possible_tags,
                        )
                    } else {
                        // Asya Connect gives no command on the command line.
                        ("", &known)
                    };
                    criterion(
                        &mut state,
                        negate,
                        value,
                        possible,
                        budget,
                        |value, budget| {
                            if value.is_empty() {
                                Ok(argument.is_empty())
                            } else {
                                Ok(match_pattern_list(value, argument, false, budget)? == 1)
                            }
                        },
                    )?;
                }
                "sessiontype" => criterion(
                    &mut state,
                    negate,
                    session_type(self.options.session_type.as_deref()),
                    &self.possible_sessions,
                    budget,
                    |kind, budget| Ok(match_pattern_list(kind, argument, false, budget)? == 1),
                )?,
                "localnetwork" | "version" | "exec" => {
                    if name == "localnetwork" {
                        check_cidr_list(argument).map_err(error)?;
                    }
                    if name == "exec" {
                        // Expanded first, as `ssh` does even when it skips the command.
                        let tokens = self.path_tokens()?;
                        expand(argument, TokenSet::Command, &tokens, &|_| None)?;
                    }
                    // Not evaluated: it needs the network, the client's version or a command
                    // run. When it would decide the block, the block is taken as not applying
                    // and the criterion is reported.
                    if state == Applies::Yes
                        && let Some(criterion) = not_evaluated(&name)
                    {
                        self.options.unevaluated(criterion, argument);
                        state = Applies::Maybe(criterion);
                    }
                }
                _ => {
                    return Err(error(LineError::quoting(
                        "Unsupported Match attribute",
                        &name,
                    )));
                }
            }
        }
        if attributes == 0 {
            return Err(error("One or more attributes required for Match".into()));
        }
        Ok(state)
    }

    /// `Include`.
    fn include(
        &mut self,
        path: &Path,
        number: usize,
        args: &Args,
        flags: Flags,
        active: &mut Applies,
        depth: usize,
    ) -> Result<(), ConfigError> {
        for arg in args.iter() {
            if arg.is_empty() {
                return Err(syntax(path, number, "keyword include empty argument"));
            }
            let tokens = self.path_tokens()?;
            let missing = Cell::new(false);
            let environment = |name: &str| {
                self.local.variable(name).or_else(|| {
                    missing.set(true);
                    Some(String::new())
                })
            };
            let expanded = expand(arg, TokenSet::Files, &tokens, &environment)?;
            if missing.get() {
                // `ssh` skips the line ("Unable to expand user config file").
                if *active != Applies::No {
                    self.options.unevaluated("include", arg);
                }
                continue;
            }
            let pattern = include_pattern(&expanded, flags.user, &self.local.paths)
                .map_err(|reason| syntax(path, number, reason))?;
            let matches = self.files.glob(&pattern, self.local)?;
            if matches.is_empty() && !self.files.trusted() && *active != Applies::No {
                // An imported configuration brings only its own files: what it would read
                // from this computer is not read, and said so where it may have mattered.
                self.options.unevaluated("include", arg);
            }
            let outer = *active;
            for found in matches.iter() {
                self.visits += 1;
                if self.visits > MAX_FILES {
                    return Err(ConfigError::TooManyFiles);
                }
                let inner = Flags {
                    user: flags.user,
                    check: true,
                    outer,
                };
                let opened = self.read_file(found, inner, active, depth + 1)?;
                if !opened {
                    return Err(syntax(
                        path,
                        number,
                        LineError::quoting("Can't open user config file", &found.to_string_lossy()),
                    ));
                }
                // An included file's `Host` and `Match` do not change the including file's
                // state.
                *active = outer;
            }
        }
        Ok(())
    }
}

/// Whether a `Host` line's patterns take `host`: one of them does and no negated one before the
/// end of the line. `empty` is the error for an empty pattern, met only when `ssh` reaches it.
fn host_line(
    patterns: &Args,
    host: &str,
    budget: &mut Budget,
    empty: &impl Fn() -> ConfigError,
) -> Result<bool, ConfigError> {
    let mut matched = false;
    for pattern in patterns.iter() {
        if pattern.is_empty() {
            return Err(empty());
        }
        let (negated, pattern) = match pattern.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, pattern),
        };
        if match_pattern(host.as_bytes(), pattern.as_bytes(), budget).map_err(too_complex)? {
            if negated {
                return Ok(false);
            }
            matched = true;
        }
    }
    Ok(matched)
}

/// What `Match sessiontype` is matched against for a `SessionType`.
fn session_type(configured: Option<&str>) -> &'static str {
    match configured {
        Some("subsystem") => "subsystem",
        Some("none") => "none",
        _ => "shell",
    }
}

/// An `Include` path anchored as `readconf.c` anchors it: a user's file may use `~/`, a
/// system file may not; a path that is not full is under `~/.ssh` or the system's folder.
pub(crate) fn include_pattern(
    expanded: &str,
    user: bool,
    paths: &Paths,
) -> Result<String, LineError> {
    let bad = || LineError::quoting("bad include path", expanded);
    if expanded.starts_with('~') && !user {
        return Err(bad());
    }
    if paths.is_full(expanded) || expanded.starts_with('~') {
        Ok(expanded.to_owned())
    } else if user {
        Ok(format!("~/.ssh/{expanded}"))
    } else {
        paths.system_file(expanded).ok_or_else(bad)
    }
}

/// Reads the files of a configuration that do not depend on the host (the top-level files
/// and the `Include`s without tokens or variables), so errors in them show when the
/// configuration is loaded and the import can list their hosts.
pub(crate) struct StaticWalk<'a> {
    pub(crate) files: &'a Files,
    pub(crate) local: &'a LocalContext,
    /// Files included so far.
    pub(crate) count: usize,
    /// Bytes walked so far, a file counted each time it is included.
    pub(crate) bytes: usize,
    /// `Include` paths of a configuration the user did not write that none of its files has.
    pub(crate) not_read: usize,
}

impl StaticWalk<'_> {
    /// Walks `top` and what it includes, calling `visit` with each file read. `Ok(false)`
    /// when `top` is not there.
    pub(crate) fn walk(
        &mut self,
        top: &TopFile,
        visit: &mut dyn FnMut(&ParsedFile) -> Result<(), ConfigError>,
    ) -> Result<bool, ConfigError> {
        self.file(&top.path, top.user, top.check, 0, visit)
    }

    fn file(
        &mut self,
        path: &Path,
        user: bool,
        check: bool,
        depth: usize,
        visit: &mut dyn FnMut(&ParsedFile) -> Result<(), ConfigError>,
    ) -> Result<bool, ConfigError> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(ConfigError::IncludeTooDeep);
        }
        let check = (check && self.files.trusted()).then_some(self.local.uid);
        let Some(file) = self.files.get(path, check)? else {
            return Ok(false);
        };
        self.bytes = self.bytes.saturating_add(file.bytes);
        if self.bytes > MAX_PASS_BYTES {
            return Err(ConfigError::TooMuchInput);
        }
        visit(&file)?;
        for line in &file.lines {
            let Directive::Include(args) = &line.directive else {
                continue;
            };
            for arg in args.iter() {
                if arg.is_empty() {
                    return Err(syntax(path, line.number, "keyword include empty argument"));
                }
                if arg.contains('%') || arg.contains("${") {
                    // Such a configuration sees no variables, so this one is never read.
                    if arg.contains("${") && !self.files.trusted() {
                        self.not_read += 1;
                    }
                    continue;
                }
                let pattern = include_pattern(arg, user, &self.local.paths)
                    .map_err(|reason| syntax(path, line.number, reason))?;
                let matches = self.files.glob(&pattern, self.local)?;
                if matches.is_empty() && !self.files.trusted() {
                    self.not_read += 1;
                }
                for found in matches.iter() {
                    self.count += 1;
                    if self.count > MAX_FILES {
                        return Err(ConfigError::TooManyFiles);
                    }
                    if !self.file(found, user, true, depth + 1, visit)? {
                        return Err(syntax(
                            path,
                            line.number,
                            LineError::quoting(
                                "Can't open user config file",
                                &found.to_string_lossy(),
                            ),
                        ));
                    }
                }
            }
        }
        Ok(true)
    }
}

/// `addr_match_cidr_list(NULL, list)`: every entry an address or a network with no host
/// bits set.
fn check_cidr_list(list: &str) -> Result<(), LineError> {
    for entry in list.split(',') {
        if entry.is_empty() {
            return Err(LineError::quoting("empty entry in list", list));
        }
        if entry.len() > 46 + 3 {
            return Err(LineError::quoting("list entry too long", entry));
        }
        if !entry
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':' || b == b'/')
        {
            return Err(LineError::quoting(
                "list entry contains invalid characters",
                entry,
            ));
        }
        let (address, mask) = match entry.split_once('/') {
            Some((address, mask)) => (address, Some(mask)),
            None => (entry, None),
        };
        let (bits, width): (u128, u32) = if let Some(v4) = inet_aton(address) {
            (u128::from(v4), 32)
        } else if let Ok(v6) = address.parse::<Ipv6Addr>() {
            (u128::from(v6), 128)
        } else {
            return Err(LineError::quoting("Invalid network entry", entry));
        };
        let mask = match mask {
            Some(mask) => {
                let parsed = keywords::strtonum(mask, 0, i64::from(i32::MAX))
                    .ok_or_else(|| LineError::quoting("Invalid network entry", entry))?;
                u32::try_from(parsed).unwrap_or(u32::MAX)
            }
            None => width,
        };
        // The bits below the mask, all of them for `/0` (`addr_host_is_all0s` in `addr.c`).
        let host_mask = match width.checked_sub(mask) {
            Some(host) => 1u128.checked_shl(host).map_or(u128::MAX, |bit| bit - 1),
            None => {
                return Err(LineError::quoting("Invalid network entry", entry));
            }
        };
        if bits & host_mask != 0 {
            return Err(LineError::quoting(
                "Inconsistent mask length for network",
                entry,
            ));
        }
    }
    Ok(())
}

/// `inet_aton` as glibc's numeric `getaddrinfo` reads IPv4 (`a`, `a.b`, `a.b.c`, `a.b.c.d`;
/// each part decimal, octal with a leading 0, or hexadecimal with `0x`).
fn inet_aton(text: &str) -> Option<u32> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut values = Vec::with_capacity(parts.len());
    for part in &parts {
        let (digits, radix) =
            if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                (hex, 16)
            } else if part.len() > 1 && part.starts_with('0') {
                (&part[1..], 8)
            } else {
                (*part, 10)
            };
        if digits.is_empty() && radix != 8 {
            return None;
        }
        let value = if digits.is_empty() {
            0
        } else {
            u32::from_str_radix(digits, radix).ok()?
        };
        values.push(value);
    }
    let (last, leading) = values.split_last()?;
    let mut address = 0u32;
    for (index, &value) in leading.iter().enumerate() {
        if value > 255 {
            return None;
        }
        address |= value << (24 - 8 * index);
    }
    let room = 32 - 8 * u32::try_from(leading.len()).ok()?;
    if room < 32 && *last >= (1u32 << room) {
        return None;
    }
    Some(address | last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_as_addr_match_cidr_list() {
        for good in [
            "192.0.2.0/24",
            "192.0.2.1",
            "2001:db8::/32",
            "192.0.2.0/24,198.51.100.0/24",
            "10/32",
            "0/0",
            "::/0",
            "0.0.0.0/0",
        ] {
            assert!(check_cidr_list(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "192.0.2.1/24",
            "192.0.2.0/33",
            "192.0.2.0/x",
            "host.example.org",
            "192.0.2.0/24,",
            "2001:db8::1/32",
            "300.0.0.0",
            "2001:db8::/0",
            "192.0.2.0/0",
            "::/129",
        ] {
            assert!(check_cidr_list(bad).is_err(), "{bad}");
        }
        assert_eq!(inet_aton("10.1"), Some(0x0a00_0001));
        assert_eq!(inet_aton("010.0.0.1"), Some(0x0800_0001));
        assert_eq!(inet_aton("1.2.3.4.5"), None);
    }

    #[test]
    fn include_paths_are_anchored() {
        let unix = |path, user| include_pattern(path, user, &Paths::Unix);
        assert_eq!(unix("a/*.conf", true).unwrap(), "~/.ssh/a/*.conf");
        assert_eq!(unix("a.conf", false).unwrap(), "/etc/ssh/a.conf");
        assert_eq!(unix("/x", false).unwrap(), "/x");
        assert!(unix("~/x", false).is_err());
        // Names like any other there.
        assert_eq!(unix(r"C:\x", true).unwrap(), r"~/.ssh/C:\x");
    }

    #[test]
    fn include_paths_are_anchored_on_windows() {
        let program_data = Some(r"C:\ProgramData".to_owned());
        let paths = Paths::Windows { program_data };
        let windows = |path, user| include_pattern(path, user, &paths);
        assert_eq!(windows(r"a\*.conf", true).unwrap(), r"~/.ssh/a\*.conf");
        assert_eq!(
            windows("a.conf", false).unwrap(),
            r"C:\ProgramData\ssh\a.conf"
        );
        for full in [
            r"D:\x",
            "d:/x",
            r"\x",
            "/x",
            r"__PROGRAMDATA__\ssh\x",
            r"\\server.example.com\x",
        ] {
            assert_eq!(windows(full, true).unwrap(), full);
            assert_eq!(windows(full, false).unwrap(), full);
        }
        assert!(windows(r"~\x", true).is_ok() && windows(r"~\x", false).is_err());
        let unknown = Paths::Windows { program_data: None };
        assert!(include_pattern("a.conf", false, &unknown).is_err());
    }
}
