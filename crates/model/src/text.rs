//! Checked text: names, user names, credential names, notes and the other free-text fields.
//!
//! Every one of them may come from a shared source or an import, that is from someone else
//! (ARCHITECTURE section 10.2), and is shown as plain text (DESIGN principle 7). So each type here
//! refuses, at construction, what could make text read as something it is not or break a line it
//! is shown on, and lengths beyond a stated maximum:
//!
//! - control characters (escape, carriage return, NUL…, General Category Cc), and the line and
//!   paragraph separators U+2028 and U+2029;
//! - the characters that change the direction of text ("Trojan Source", CVE-2021-42574);
//! - every character that draws nothing: the whole of General Category Cf (zero-width space,
//!   word joiner, byte order mark, invisible operators, tags, the format controls of some
//!   scripts) and the whole of Default_Ignorable_Code_Point (soft hyphen, the combining grapheme
//!   joiner, the Hangul fillers, the Khmer inherent vowels, the Mongolian free variation
//!   selectors, the variation selectors), as of Unicode 18.
//!
//! A few of those are needed by real writing, and are allowed only where they do that, so they
//! can never be what tells two names apart:
//!
//! - the zero-width non-joiner and joiner (U+200C, U+200D) after a virama (RFC 5892, appendix
//!   A.1 and A.2: Indic conjuncts); the non-joiner also between a letter that joins to the
//!   following one and a letter that joins to the preceding one, with only transparent marks
//!   between (A.1, the joining types of Arabic, Persian, Syriac…); the joiner also between two
//!   Extended_Pictographic characters (emoji sequences such as a family), past the emoji
//!   modifiers and U+FE0F of the first;
//! - the text and emoji presentation selectors U+FE0E and U+FE0F after an emoji that is not
//!   ASCII, or after `#`, `*` or a digit that a combining keycap (U+20E3) follows;
//! - the ideographic variation selectors U+E0100 to U+E01EF after a CJK unified ideograph.
//!
//! The properties come from the Unicode Character Database, generated into `unicode_tables.rs`
//! by `crates/model/tools/unicode_tables.py`.
//!
//! A value of these types is therefore always valid; there is no unchecked way to make one.
//! [`is_plain_line`] and [`sanitize_line`] apply the same rule to text that is not a field (a
//! file name, a key name read from a file) before it is shown.

use std::fmt;

use crate::error::FieldProblem;
use crate::unicode_tables::{
    DEFAULT_IGNORABLE, EMOJI, EMOJI_MODIFIER, EXTENDED_PICTOGRAPHIC, FORMAT, JOINS_LEFT,
    JOINS_RIGHT, TRANSPARENT, UNIFIED_IDEOGRAPH, VIRAMA, contains,
};

/// Characters that change the direction of the text around them, or mark it: ALM, LRM, RLM, the
/// embeddings and overrides (LRE, RLE, PDF, LRO, RLO) and the isolates (LRI, RLI, FSI, PDI).
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

const ZWNJ: char = '\u{200C}';
const ZWJ: char = '\u{200D}';
const TEXT_PRESENTATION: char = '\u{FE0E}';
const EMOJI_PRESENTATION: char = '\u{FE0F}';
const KEYCAP: char = '\u{20E3}';

/// Whether the joiner at `at` is where a script or an emoji sequence needs it (module docs).
fn joiner_allowed(chars: &[char], at: usize) -> bool {
    let before = at.checked_sub(1).and_then(|i| chars.get(i)).copied();
    if before.is_some_and(|b| contains(VIRAMA, b)) {
        return true;
    }
    let after = chars.get(at + 1).copied();
    match chars.get(at) {
        Some(&ZWNJ) => {
            let left = chars
                .get(..at)
                .unwrap_or_default()
                .iter()
                .rev()
                .find(|c| !contains(TRANSPARENT, **c));
            let right = chars
                .get(at + 1..)
                .unwrap_or_default()
                .iter()
                .find(|c| !contains(TRANSPARENT, **c));
            left.is_some_and(|c| contains(JOINS_LEFT, *c))
                && right.is_some_and(|c| contains(JOINS_RIGHT, *c))
        }
        Some(&ZWJ) => {
            let pictograph = chars
                .get(..at)
                .unwrap_or_default()
                .iter()
                .rev()
                .find(|c| **c != EMOJI_PRESENTATION && !contains(EMOJI_MODIFIER, **c));
            pictograph.is_some_and(|c| contains(EXTENDED_PICTOGRAPHIC, *c))
                && after.is_some_and(|c| contains(EXTENDED_PICTOGRAPHIC, c))
        }
        _ => false,
    }
}

/// Whether the presentation selector at `at` follows an emoji (module docs).
fn presentation_allowed(chars: &[char], at: usize) -> bool {
    let before = at.checked_sub(1).and_then(|i| chars.get(i)).copied();
    let after = chars.get(at + 1).copied();
    match before {
        Some(b) if !b.is_ascii() => contains(EMOJI, b),
        Some('#' | '*' | '0'..='9') => after == Some(KEYCAP),
        _ => false,
    }
}

/// What is wrong with the character at `at` in text shown on one line (or on several, with
/// `multiline`).
fn char_problem(chars: &[char], at: usize, multiline: bool) -> Option<FieldProblem> {
    let c = *chars.get(at)?;
    let allowed_control = multiline && matches!(c, '\n' | '\t');
    if (c.is_control() && !allowed_control) || matches!(c, '\u{2028}' | '\u{2029}') {
        return Some(FieldProblem::ControlCharacter);
    }
    if is_bidi_control(c) {
        return Some(FieldProblem::BidiControl);
    }
    let allowed = match c {
        ZWNJ | ZWJ => joiner_allowed(chars, at),
        TEXT_PRESENTATION | EMOJI_PRESENTATION => presentation_allowed(chars, at),
        '\u{E0100}'..='\u{E01EF}' => at
            .checked_sub(1)
            .and_then(|i| chars.get(i))
            .is_some_and(|b| contains(UNIFIED_IDEOGRAPH, *b)),
        _ => !contains(DEFAULT_IGNORABLE, c) && !contains(FORMAT, c),
    };
    (!allowed).then_some(FieldProblem::InvisibleCharacter)
}

/// The first problem of a character in `text`, with the rule of the one-line or multi-line text
/// types.
fn first_char_problem(text: &str, multiline: bool) -> Option<FieldProblem> {
    let chars: Vec<char> = text.chars().collect();
    (0..chars.len()).find_map(|at| char_problem(&chars, at, multiline))
}

/// Whether `text` holds only characters a one-line text field takes: no control characters, no
/// line separators, no direction controls, no invisible characters outside the places writing
/// needs them (the module's rule). Length and surrounding spaces are not checked.
pub fn is_plain_line(text: &str) -> bool {
    first_char_problem(text, false).is_none()
}

/// `text` made safe to show on one line: every character a one-line text field refuses becomes
/// U+FFFD REPLACEMENT CHARACTER, so a name read from a file can be shown without hiding or
/// faking anything.
pub fn sanitize_line(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    (0..chars.len())
        .map(|at| match char_problem(&chars, at, false) {
            Some(_) => '\u{FFFD}',
            None => chars.get(at).copied().unwrap_or('\u{FFFD}'),
        })
        .collect()
}

/// Whether free text looks like it holds a secret: a PEM block (`-----BEGIN … KEY-----`), a
/// password given to a command (`sshpass -p`, also in one word, PuTTY's `-pw`, `--password`,
/// `--proxy-auth user:password`), one in an address (`http://user:password@proxy`), or written as
/// `password=…`, `passwd=…`, `sshpass=…`, `proxyauth=…`, `token=…`, `secret=…`, `apikey=…`. Used to
/// warn, never to refuse: notes and commands are the user's, and the words can be innocent; but
/// whoever reads a shared source reads them too. Nothing that must not leak rests on it.
pub fn looks_like_secret(text: &str) -> bool {
    let lower = text.to_lowercase();
    if lower.contains("-----begin ") {
        return true;
    }
    let words: Vec<&str> = lower.split_whitespace().collect();
    let option_with_value = words.windows(2).any(|pair| match pair {
        ["-pw" | "--password" | "--passwd" | "--pass", _] => true,
        // ncat and curl: a user name with its password.
        ["--proxy-auth" | "--proxy-user", value] => value.contains(':'),
        _ => false,
    });
    // As it was written: `-P` of sshpass is another option than `-p`.
    if option_with_value
        || sshpass_has_password(text)
        || lower.split("://").skip(1).any(has_password)
    {
        return true;
    }
    let squashed: String = lower
        .chars()
        .filter(|c| !matches!(c, '_' | '-') && !c.is_whitespace())
        .collect();
    [
        "password=",
        "passwd=",
        "passphrase=",
        "sshpass=",
        "proxyauth=",
        "token=",
        "secret=",
        "apikey=",
    ]
    .iter()
    .any(|pattern| squashed.contains(pattern))
}

/// Whether an `sshpass` in `text` is given its password (`-p secret`, `-psecret`, `-vpsecret`), and not
/// a program it runs: `sshpass -e ssh -p 22` has none.
fn sshpass_has_password(text: &str) -> bool {
    let mut words = text.split_whitespace();
    while let Some(word) = words.next() {
        let program = word.trim_matches(['"', '\'']).to_lowercase();
        if !(program.ends_with("sshpass") || program.ends_with("sshpass.exe")) {
            continue;
        }
        while let Some(options) = words.clone().next().and_then(|word| word.strip_prefix('-')) {
            words.next();
            match options.trim_start_matches(['e', 'v']).chars().next() {
                Some('p') => return true,
                // Its value is the next word, when it is not in this one.
                Some('f' | 'd' | 'P') if options.len() == 1 => {
                    words.next();
                }
                _ => {}
            }
        }
    }
    false
}

/// Whether what follows `://` begins with a user name and a password.
fn has_password(address: &str) -> bool {
    let authority = address
        .split(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
        .next()
        .unwrap_or_default();
    authority
        .rsplit_once('@')
        .and_then(|(user, _)| user.split_once(':'))
        .is_some_and(|(_, password)| !password.is_empty())
}

/// How a field's text is checked.
#[derive(Clone, Copy)]
struct Rule {
    /// The most characters (Unicode scalar values) allowed.
    max_chars: usize,
    /// New lines and tabs allowed (notes only).
    multiline: bool,
    /// Whether spaces at the start or the end are refused.
    trimmed: bool,
}

impl Rule {
    const fn line(max_chars: usize) -> Self {
        Self {
            max_chars,
            multiline: false,
            trimmed: true,
        }
    }
}

fn check(text: &str, rule: Rule) -> Result<(), FieldProblem> {
    if text.is_empty() {
        return Err(FieldProblem::Empty);
    }
    if text.chars().nth(rule.max_chars).is_some() {
        return Err(FieldProblem::TooLong {
            max: rule.max_chars,
        });
    }
    if let Some(problem) = first_char_problem(text, rule.multiline) {
        return Err(problem);
    }
    if rule.trimmed
        && (text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace))
    {
        return Err(FieldProblem::SurroundingWhitespace);
    }
    Ok(())
}

macro_rules! text_type {
    ($(#[$doc:meta])* $name:ident, $rule:expr $(, extra = $extra:path)?) => {
        text_type!(@type $(#[$doc])* $name, $rule $(, extra = $extra)?);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(&self.0, f)
            }
        }
    };
    (@type $(#[$doc:meta])* $name:ident, $rule:expr $(, extra = $extra:path)?) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// The most characters this field takes.
            pub const MAX_CHARS: usize = $rule.max_chars;

            /// Checks `text` and wraps it.
            pub fn new(text: impl Into<String>) -> Result<Self, FieldProblem> {
                let text = text.into();
                check(&text, $rule)?;
                $($extra(&text)?;)?
                Ok(Self(text))
            }

            /// The text.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// The text, owned.
            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

text_type!(
    /// The name of a connection or a folder, as the tree shows it: 1 to 128 characters on one
    /// line, no spaces at the ends.
    Name,
    Rule::line(128)
);

text_type!(
    /// A user name to sign in as: 1 to 256 characters on one line. It may hold `@` and `\`
    /// (`user@example.org`, `EXAMPLE\user`).
    ///
    /// It may not hold whitespace or any of `' ` " $ ; & < > | ( ) { }`, start with `-` or end
    /// with `\`. A user name is expanded into commands (`%r` of a `ProxyCommand`, the
    /// `ssh_config` it is exported to), and a shared source could write one that is a command:
    /// this is the set OpenSSH 9.6 refuses in user names for the same reason (`valid_ruser` in
    /// `ssh.c`, CVE-2023-51385), with `$` and every whitespace added, since `$` expands in a shell
    /// and a space splits a word. A Windows account whose name has a space is typed when
    /// connecting instead of being saved.
    UserName,
    Rule::line(256),
    extra = check_user
);

text_type!(
    /// The **name** of a credential, never the credential: 1 to 128 characters on one line.
    ///
    /// A connection says which credential it signs in with by naming it (`team-deploy`); each
    /// user resolves the name in their own store (their vault, HashiCorp Vault / OpenBao, or a
    /// question at every connection). A shared source therefore holds no secret, and this type is
    /// the only way a connection refers to one (CLAUDE.md, "Credentials are referenced, not
    /// copied").
    CredentialName,
    Rule::line(128)
);

text_type!(
    /// The Windows domain of an RDP sign-in: 1 to 255 characters on one line.
    Domain,
    Rule::line(255)
);

text_type!(
    /// Free notes about a connection or a folder: 1 to 2,048 characters; new lines and tabs are
    /// allowed, other control characters are not.
    Notes,
    Rule {
        max_chars: 2048,
        multiline: true,
        trimmed: false
    }
);

text_type!(
    /// A short description of a tunnel ("The database, from here"): 1 to 80 characters on one
    /// line.
    Description,
    Rule::line(80)
);

text_type!(
    /// The HashiCorp Vault / OpenBao SSH role that signs a certificate (`ops`): 1 to 128 letters,
    /// digits, `.`, `_` or `-`, and not only dots. It becomes a segment of a URL path
    /// (`/v1/<mount>/sign/<role>`), so nothing that could leave that segment is allowed.
    VaultRole,
    Rule::line(128),
    extra = check_role
);

text_type!(
    /// The address of the HashiCorp Vault / OpenBao server this computer is set up with
    /// (`https://vault.example.org:8200`), to name it in what the user allows. It is not read here:
    /// what to connect to is the setting itself. Written as the client of
    /// these servers writes an address it parsed, see [`crate::VaultSigner`]; as long as one can be
    /// (2,048 bytes, a port it adds, and an IPv6 address written in full).
    VaultAddress,
    Rule::line(2064)
);

text_type!(
    /// The namespace on that server (`team/prod`), to name it in what the user allows: as
    /// long as the client of these servers takes one (4,096 bytes, and the `/` it ends it with).
    VaultNamespace,
    Rule::line(4097)
);

text_type!(
    /// Where the secrets engine that signs is mounted there (`ssh`), to name it in what the user
    /// allows: as long as the client of these servers takes one (4,096 bytes).
    VaultMount,
    Rule::line(4096)
);

text_type!(
    /// The path of an SSH private key file the connection signs in with, as `IdentityFile` names
    /// it: absolute, or starting with `~/`, without a `..` part, 1 to 1,024 characters on one line.
    /// The path to open comes from [`KeyPath::to_open`] alone. Asya Connect keeps only the path;
    /// the key stays where it is and is read by the main process when it signs.
    ///
    /// A key path is a power ([`crate::Powers`]): a shared source could point it at any file of
    /// the user's. Whoever reads the file it names (M3) must therefore: use it only after the
    /// user approved the connection's powers; open it with `O_NONBLOCK | O_NOCTTY | O_CLOEXEC`
    /// (a FIFO or a device put there cannot block or take over a terminal); check with `fstat`
    /// on the open descriptor that it is a regular file; and read at most a bounded size (a
    /// private key file is a few KiB; 64 KiB is plenty), refusing anything larger. The bytes are
    /// a secret from then on.
    KeyPath,
    Rule::line(1024),
    extra = crate::path::check
);

text_type!(
    @type
    /// An SSH `ProxyCommand` kept from an import: 1 to 1,024 characters on one line.
    ///
    /// It never runs because a file says so: whoever writes a shared source could put any command
    /// here. It runs only after the user approved this exact command for this connection on
    /// their own computer; that approval is local state, never written to a source
    /// (ARCHITECTURE section 10.3, [`crate::Powers`]).
    ///
    /// It runs without a shell (docs/SSH.md section 6.2): it is split into words first, and each token
    /// is expanded inside its own word, so that a value never adds a word or an operator (the hole of
    /// CVE-2023-51385). The tokens are OpenSSH's for this option ([`ProxyCommand::TOKENS`]): `%h` and
    /// `%n` the connection's host (never its name, which no approval covers; in quick connect `%n` is
    /// what was typed), `%p` the port, `%r` the user, `%k` the host-key alias or else `%n`, `%%` a
    /// percent sign. A command with any other is kept and never run ([`ProxyCommand::unknown_token`]).
    /// The values are checked here too ([`crate::Host`] holds only letters, digits, `.`, `-`, `_`
    /// and `:`; [`UserName`] refuses shell characters), but the runner does not rely on it.
    ProxyCommand,
    Rule::line(1024)
);

impl ProxyCommand {
    /// What may follow a `%`, as in OpenSSH's `expand_proxy_command`. `%u`, the local user elsewhere in
    /// an `ssh_config`, is not among them.
    pub const TOKENS: [char; 6] = ['h', 'n', 'p', 'r', 'k', '%'];

    /// Whether it has the token `%` with this character. `%%h` is a percent sign and an `h`.
    pub fn has_token(&self, token: char) -> bool {
        self.tokens().any(|found| found == Some(token))
    }

    /// The first token that means nothing here (`%u`), a `%` at the end alone: such a command is
    /// refused when it is to run, as OpenSSH refuses it.
    pub fn unknown_token(&self) -> Option<String> {
        self.tokens().find_map(|token| match token {
            Some(known) if Self::TOKENS.contains(&known) => None,
            Some(other) => Some(format!("%{other}")),
            None => Some("%".to_owned()),
        })
    }

    /// What follows each `%` that begins a token; `None` for one at the end.
    fn tokens(&self) -> impl Iterator<Item = Option<char>> + '_ {
        let mut rest = self.0.chars();
        std::iter::from_fn(move || {
            rest.find(|c| *c == '%')?;
            Some(rest.next())
        })
    }
}

impl fmt::Debug for ProxyCommand {
    /// Without the command, which can have a password in it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyCommand(..)")
    }
}

text_type!(
    /// The name an SSH host key is looked up and saved under instead of the host's own
    /// (`HostKeyAlias`): 1 to 255 characters on one line, compared without case as OpenSSH does.
    ///
    /// It holds no whitespace and none of `@ ? * # [ ] | ' " \ , !`, the characters that mean
    /// something else in a `known_hosts` line: a key could never be saved under such a name.
    HostKeyAlias,
    Rule::line(255),
    extra = check_alias
);

text_type!(
    /// The path of a file of trusted or revoked host keys (`UserKnownHostsFile`,
    /// `GlobalKnownHostsFile`, `RevokedHostKeys`): a full path as Linux, macOS (`/…`) or Windows
    /// (`C:\…`, `C:/…`) writes it, or one starting with `~/`, 1 to 1,024 characters on one line.
    /// Never one of another computer (`\\server\…`), nor one with a `..` part. The path to open
    /// comes from [`HostKeyFile::to_open`] alone.
    ///
    /// As with a [`KeyPath`], a shared source could name any file of the user's: whoever reads it
    /// does so only after the user approved the connection's powers ([`crate::Powers`]), opens it
    /// so that a FIFO or a device cannot block, and reads at most a bounded size.
    HostKeyFile,
    Rule::line(1024),
    extra = crate::path::check
);

text_type!(
    /// Where an ssh-agent listens, as `IdentityAgent` and `SSH_AUTH_SOCK` name it: a socket of Linux
    /// or macOS, or a named pipe of Windows, 1 to 1,024 characters on one line.
    ///
    /// A socket's path follows the rule of every other path ([`KeyPath`]). A pipe is written
    /// `\\.\pipe\name`, or with `/` as OpenSSH's own files often do, and no part of its name may be
    /// empty or made of dots: Windows goes up with `..` there too, `\\.\pipe\..\UNC\server\pipe\x` is a
    /// pipe of another computer, and opening it signs in there with the user's account. Refused on
    /// every system, as the same file goes to a Windows computer next. What to open comes from
    /// [`AgentPath::to_open`] alone.
    AgentPath,
    Rule::line(1024),
    extra = crate::path::check_agent
);

text_type!(
    /// The terminal type an SSH server is told (`TERM`), a name of its terminfo database: 1 to 64
    /// letters, digits, `.`, `_`, `+` or `-`, starting with a letter or a digit. The server's
    /// programs look a file up by it, so nothing that could be a path is allowed.
    TerminalType,
    Rule::line(64),
    extra = check_terminal_type
);

impl TerminalType {
    /// The type when a connection names none: what Asya Connect's terminal is.
    pub const DEFAULT: &'static str = "xterm-256color";
}

text_type!(
    /// A folder on the server, where the Files pane starts: 1 to 1,024 characters on one line.
    /// Any path the server understands (`/srv/www`, `projects` below the home folder,
    /// `/C:/Users`); it is only ever given to the server, never to this computer.
    ServerFolder,
    Rule::line(1024)
);

text_type!(
    /// The load balancing info of a Remote Desktop farm, as its `.rdp` file has it
    /// (`loadbalanceinfo`, such as `tsv://MS Terminal Services Plugin.1.Farm`): 1 to 200 printable
    /// ASCII characters.
    ///
    /// It is sent in the first packet of the connection, as the line its routing token stands in
    /// (MS-RDPBCGR 2.2.1.1), before anything is encrypted or checked. A line end could start
    /// another field there, and is refused like every control character; the length keeps the
    /// packet within the 255 bytes its header can count, with what else it carries.
    LoadBalanceInfo,
    Rule::line(200),
    extra = check_load_balance_info
);

text_type!(
    /// The path of a file of certificate authorities (PEM) on this computer, written as that of a
    /// [`HostKeyFile`]; the path to open comes from [`CertificateFile::to_open`] alone.
    ///
    /// The authorities in it vouch for the server, so it is a power ([`crate::Powers`]) as the
    /// files of host keys are, and read under the same conditions as a [`HostKeyFile`].
    CertificateFile,
    Rule::line(1024),
    extra = crate::path::check
);

fn check_terminal_type(text: &str) -> Result<(), FieldProblem> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-');
    if !text.starts_with(|c: char| c.is_ascii_alphanumeric()) || !text.chars().all(allowed) {
        return Err(FieldProblem::InvalidCharacter {
            allowed: "letters, digits, dots, underscores, plus signs and hyphens, a letter or a \
                      digit first",
        });
    }
    Ok(())
}

fn check_load_balance_info(text: &str) -> Result<(), FieldProblem> {
    if text.chars().all(|c| c == ' ' || c.is_ascii_graphic()) {
        Ok(())
    } else {
        Err(FieldProblem::InvalidCharacter {
            allowed: "letters without accents, digits, spaces and punctuation",
        })
    }
}

fn check_user(text: &str) -> Result<(), FieldProblem> {
    let shell = |c: char| c.is_whitespace() || "'`\"$;&<>|(){}".contains(c);
    if text.starts_with('-') || text.ends_with('\\') || text.chars().any(shell) {
        return Err(FieldProblem::UnsafeUserName);
    }
    Ok(())
}

fn check_alias(text: &str) -> Result<(), FieldProblem> {
    let special = |c: char| c.is_whitespace() || "@?*#[]|'\"\\,!".contains(c);
    if text.chars().any(special) {
        return Err(FieldProblem::InvalidCharacter {
            allowed: "characters other than spaces and @ ? * # [ ] | ' \" \\ , !",
        });
    }
    Ok(())
}

fn check_role(text: &str) -> Result<(), FieldProblem> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    if !text.chars().all(allowed) || text.chars().all(|c| c == '.') {
        return Err(FieldProblem::InvalidCharacter {
            allowed: "letters, digits, dots, underscores and hyphens",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_are_accepted() {
        for text in [
            "web-01",
            "Home lab",
            "Ünlü sunucu",
            "数据库",
            "a",
            "deploy@example.org",
        ] {
            assert_eq!(
                Name::new(text).map(|n| n.into_string()),
                Ok(text.to_owned())
            );
        }
    }

    #[test]
    fn empty_and_too_long_are_refused() {
        assert_eq!(Name::new(""), Err(FieldProblem::Empty));
        assert!(Name::new("x".repeat(128)).is_ok());
        assert_eq!(
            Name::new("x".repeat(129)),
            Err(FieldProblem::TooLong { max: 128 })
        );
        // Characters, not bytes: 128 four-byte characters fit.
        assert!(Name::new("😀".repeat(128)).is_ok());
    }

    #[test]
    fn control_characters_are_refused() {
        for text in [
            "a\u{1b}[31mb",
            "a\nb",
            "a\rb",
            "a\tb",
            "a\0b",
            "a\u{7f}b",
            "a\u{9b}b",
            "a\u{2028}b",
        ] {
            assert_eq!(
                Name::new(text),
                Err(FieldProblem::ControlCharacter),
                "{text:?}"
            );
        }
    }

    #[test]
    fn direction_changing_characters_are_refused() {
        for c in ['\u{202E}', '\u{2066}', '\u{2069}', '\u{200F}', '\u{061C}'] {
            assert_eq!(
                Name::new(format!("prod{c}dev")),
                Err(FieldProblem::BidiControl)
            );
        }
    }

    #[test]
    fn invisible_formatting_characters_are_refused() {
        for c in [
            '\u{00AD}',  // soft hyphen
            '\u{200B}',  // zero-width space
            '\u{2060}',  // word joiner
            '\u{2063}',  // invisible separator
            '\u{FEFF}',  // byte order mark
            '\u{180E}',  // Mongolian vowel separator
            '\u{E0041}', // tag latin capital letter A
            '\u{E0001}', // language tag
            '\u{3164}',  // Hangul filler
            '\u{115F}',  // Hangul choseong filler
            '\u{FFA0}',  // halfwidth Hangul filler
            '\u{FFF9}',  // interlinear annotation anchor
            '\u{1D173}', // musical symbol begin beam
        ] {
            assert_eq!(
                Name::new(format!("prod{c}dev")),
                Err(FieldProblem::InvisibleCharacter),
                "{c:?}"
            );
            assert_eq!(
                Notes::new(format!("prod{c}dev")),
                Err(FieldProblem::InvisibleCharacter),
                "{c:?}"
            );
        }
        // Every text type has the rule.
        assert_eq!(
            ProxyCommand::new("ssh -W %h:%p\u{200B} jump"),
            Err(FieldProblem::InvisibleCharacter)
        );
        assert_eq!(
            KeyPath::new("~/.ssh/id\u{2060}"),
            Err(FieldProblem::InvisibleCharacter)
        );
    }

    #[test]
    fn joiners_and_selectors_are_kept_only_where_writing_needs_them() {
        for text in [
            // Persian: the non-joiner between a dual-joining and a right-joining letter.
            "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}",
            // The same with a transparent mark (a fatha) before it.
            "\u{6CC}\u{64E}\u{200C}\u{62E}",
            // Devanagari: the joiner and the non-joiner after a virama.
            "\u{915}\u{94D}\u{200D}\u{937}",
            "\u{915}\u{94D}\u{200C}\u{937}",
            // Emoji: a family, a modifier and a presentation selector inside a sequence.
            "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
            "\u{1F468}\u{1F3FD}\u{200D}\u{1F9B0}",
            "\u{2764}\u{FE0F}\u{200D}\u{1F525}",
            "\u{2764}\u{FE0F}",
            "\u{2764}\u{FE0E}",
            "1\u{FE0F}\u{20E3}",
            // An ideographic variation sequence.
            "\u{845B}\u{E0100}",
        ] {
            assert!(Name::new(text).is_ok(), "{text:?}");
        }
        // The look-alike pairs of the review: the second of each must be refused.
        for text in [
            "\u{43F}\u{440}\u{200C}\u{43E}\u{434}",
            "\u{6570}\u{636E}\u{200C}\u{5E93}",
            "\u{FC}\u{200C}n\u{FC}",
            "prod\u{FE0F}",
            "prod\u{FE00}",
            "pro\u{34F}d",
            "prod\u{180B}",
            "prod\u{E0100}",
            "prod\u{17B4}",
            "prod\u{200C}dev",
            "prod\u{200D}dev",
            "\u{200D}\u{1F468}",
            "\u{1F468}\u{200D}",
            "\u{1F468}\u{200D}\u{200D}\u{1F469}",
            "\u{1F468}\u{200D} \u{1F469}",
            "1\u{FE0F}",
            "\u{FE0F}",
            "\u{845B}\u{E0100}\u{E0100}",
        ] {
            assert_eq!(
                Name::new(text),
                Err(FieldProblem::InvisibleCharacter),
                "{text:?}"
            );
        }
    }

    #[test]
    fn the_tables_say_what_unicode_says() {
        use crate::unicode_tables::*;
        for (table, inside, outside) in [
            (DEFAULT_IGNORABLE, '\u{180B}', 'a'),
            (FORMAT, '\u{200B}', 'b'),
            (VIRAMA, '\u{94D}', '\u{915}'),
            (JOINS_LEFT, '\u{6CC}', '\u{627}'),
            (JOINS_RIGHT, '\u{627}', 'a'),
            (TRANSPARENT, '\u{64E}', '\u{6CC}'),
            (EXTENDED_PICTOGRAPHIC, '\u{1F468}', '1'),
            (EMOJI, '\u{2764}', 'a'),
            (EMOJI_MODIFIER, '\u{1F3FD}', '\u{1F468}'),
            (UNIFIED_IDEOGRAPH, '\u{845B}', '\u{3042}'),
        ] {
            assert!(contains(table, inside), "{inside:?}");
            assert!(!contains(table, outside), "{outside:?}");
            assert!(
                table.windows(2).all(|w| w[0].1 < w[1].0),
                "sorted and apart"
            );
        }
    }

    #[test]
    fn lines_are_sanitized_for_showing() {
        assert!(is_plain_line("web-01.toml"));
        assert!(!is_plain_line("a\u{200B}b"));
        assert_eq!(
            sanitize_line("\u{202e}evil\n\u{1b}[2Jx\u{200B}"),
            "\u{FFFD}evil\u{FFFD}\u{FFFD}[2Jx\u{FFFD}"
        );
        assert_eq!(sanitize_line("api\0token"), "api\u{FFFD}token");
        // One character in, one out: what is kept stays where it was.
        assert_eq!(sanitize_line("Ünlü 数据库"), "Ünlü 数据库");
    }

    #[test]
    fn secrets_in_free_text_are_noticed() {
        for text in [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----",
            "plink -pw hunter2 example.org",
            "sshpass -p hunter2 ssh example.org",
            "/usr/bin/sshpass -p hunter2 ssh -W %h:%p jump",
            "tool --password hunter2",
            "tool --password=hunter2",
            "db_password = hunter2",
            "Password=hunter2",
            "api-key=abc",
            "TOKEN=abc",
            "sshpass -phunter2 ssh example.org",
            "'/usr/bin/sshpass' -v -phunter2 ssh example.org",
            "sshpass -evphunter2 ssh example.org",
            "SSHPASS=hunter2 sshpass -e ssh example.org",
            "ncat --proxy proxy.example.org --proxy-auth user:hunter2 %h %p",
            "ncat --proxy-auth=user:hunter2 %h %p",
            "socat - PROXY:proxy.example.org:%h:%p,proxyauth=user:hunter2",
            "relay http://user:hunter2@proxy.example.org:3128 %h",
            "relay --via='socks5://user:hun@ter2@proxy.example.org/x'",
        ] {
            assert!(looks_like_secret(text), "{text:?}");
        }
        for text in [
            "ssh -W %h:%p jump.example.org",
            "The password is in the team vault, entry team-deploy.",
            "nc -p 22 example.org 22",
            "Nginx front end",
            "sshpass -e ssh -p 22 example.org",
            "sshpass -f /run/user/1000/x ssh -p22 example.org",
            "sshpass -P prompt -e ssh example.org",
            "ncat --proxy-auth user %h %p",
            "ssh://deploy@example.org:22/",
            "https://example.org/a:b@c",
        ] {
            assert!(!looks_like_secret(text), "{text:?}");
        }
    }

    #[test]
    fn a_proxy_command_is_not_printed_in_logs() {
        let command = ProxyCommand::new("sshpass -phunter2 ssh %h").unwrap();
        assert_eq!(format!("{command:?}"), "ProxyCommand(..)");
        assert_eq!(command.as_str(), "sshpass -phunter2 ssh %h");
        assert_eq!(format!("{:?}", Name::new("web").unwrap()), "\"web\"");
    }

    #[test]
    fn a_proxy_command_s_tokens_are_openssh_s() {
        let command = |text: &str| ProxyCommand::new(text).unwrap();
        let known = command("relay %h %n:%p %r %k 100%%");
        assert_eq!(known.unknown_token(), None);
        assert!(
            ProxyCommand::TOKENS
                .iter()
                .all(|token| known.has_token(*token))
        );
        for (text, unknown) in [
            ("nc %u %h", Some("%u")),
            ("nc %h %", Some("%")),
            ("nc %%u %h", None),
            ("nc %%%u", Some("%u")),
            ("nc 100% %h", Some("% ")),
            ("nc %\u{e9}", Some("%\u{e9}")),
            ("nc host 22", None),
        ] {
            assert_eq!(command(text).unknown_token().as_deref(), unknown, "{text}");
        }
        assert!(!command("nc %%n %h").has_token('n'));
        assert!(!command("nc %").has_token('%'));
    }

    #[test]
    fn surrounding_spaces_are_refused_but_inner_spaces_kept() {
        assert_eq!(Name::new(" web"), Err(FieldProblem::SurroundingWhitespace));
        assert_eq!(
            Name::new("web\u{a0}"),
            Err(FieldProblem::SurroundingWhitespace)
        );
        assert!(Name::new("web 01").is_ok());
    }

    #[test]
    fn notes_take_new_lines_and_tabs_only() {
        assert!(Notes::new("Nginx front end\n\tmoved in May\n").is_ok());
        assert_eq!(Notes::new("a\rb"), Err(FieldProblem::ControlCharacter));
        assert_eq!(Notes::new("a\u{1b}b"), Err(FieldProblem::ControlCharacter));
        assert_eq!(
            Notes::new("x".repeat(2049)),
            Err(FieldProblem::TooLong { max: 2048 })
        );
    }

    #[test]
    fn user_names_cannot_become_shell_syntax() {
        for good in ["deploy", "user@example.org", "EXAMPLE\\user", "a-b.c_d+e"] {
            assert!(UserName::new(good).is_ok(), "{good}");
        }
        for bad in [
            "a b",
            "a\u{a0}b",
            "-oProxyCommand=x",
            "user\\",
            "x;id",
            "x`id`",
            "x$(id)",
            "$HOME",
            "a|b",
            "a&b",
            "a<b",
            "a>b",
            "a'b",
            "a\"b",
            "a{b}",
        ] {
            assert_eq!(
                UserName::new(bad),
                Err(FieldProblem::UnsafeUserName),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn vault_roles_stay_one_url_segment() {
        assert!(VaultRole::new("ops").is_ok());
        assert!(VaultRole::new("ops.read_only-2").is_ok());
        for text in ["..", ".", "ops/../root", "ops?x=1", "ops role", "ops%2f"] {
            assert!(
                matches!(
                    VaultRole::new(text),
                    Err(FieldProblem::InvalidCharacter { .. })
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn key_paths_are_absolute_or_home_relative() {
        assert!(KeyPath::new("~/.ssh/id_ed25519").is_ok());
        assert!(KeyPath::new("/home/user/.ssh/id_ed25519").is_ok());
        assert_eq!(
            KeyPath::new("id_ed25519"),
            Err(FieldProblem::NotAbsolutePath)
        );
        assert_eq!(
            KeyPath::new("~user/.ssh/id"),
            Err(FieldProblem::NotAbsolutePath)
        );
    }

    #[test]
    fn terminal_types_are_names_of_a_terminfo_entry() {
        for good in [
            TerminalType::DEFAULT,
            "vt100",
            "screen.xterm-256color",
            "9term",
            "xterm+256",
        ] {
            assert!(TerminalType::new(good).is_ok(), "{good}");
        }
        for bad in [
            "../x", "a/b", "-x", ".x", "xterm 1", "x;id", "x\u{e9}", "$TERM",
        ] {
            assert!(
                matches!(
                    TerminalType::new(bad),
                    Err(FieldProblem::InvalidCharacter { .. })
                ),
                "{bad}"
            );
        }
        assert!(TerminalType::new("x".repeat(65)).is_err());
    }

    #[test]
    fn load_balancing_info_is_one_printable_ascii_line() {
        for good in [
            "tsv://MS Terminal Services Plugin.1.Farm",
            "Cookie: msts=1.2.3",
        ] {
            assert!(LoadBalanceInfo::new(good).is_ok(), "{good}");
        }
        assert_eq!(
            LoadBalanceInfo::new("tsv://farm\r\nCookie: x"),
            Err(FieldProblem::ControlCharacter)
        );
        assert!(matches!(
            LoadBalanceInfo::new("tsv://f\u{e4}rm"),
            Err(FieldProblem::InvalidCharacter { .. })
        ));
        assert!(LoadBalanceInfo::new("x".repeat(200)).is_ok());
        assert!(LoadBalanceInfo::new("x".repeat(201)).is_err());
    }

    #[test]
    fn a_start_folder_is_any_path_and_a_certificate_file_one_of_this_computer() {
        for good in ["/srv/www", "projects/web", "~", "/C:/Users/web"] {
            assert!(ServerFolder::new(good).is_ok(), "{good}");
        }
        assert_eq!(
            ServerFolder::new("/srv\n/www"),
            Err(FieldProblem::ControlCharacter)
        );
        assert!(CertificateFile::new("~/team-ca.pem").is_ok());
        assert_eq!(
            CertificateFile::new("team-ca.pem"),
            Err(FieldProblem::NotAbsolutePath)
        );
    }

    #[test]
    fn host_key_files_are_absolute_or_home_relative() {
        assert!(HostKeyFile::new("~/.ssh/known_hosts").is_ok());
        assert!(HostKeyFile::new("/etc/ssh/ssh known hosts").is_ok());
        // `none` is an empty list, not a file.
        for text in ["none", "known_hosts", "~user/known_hosts"] {
            assert_eq!(
                HostKeyFile::new(text),
                Err(FieldProblem::NotAbsolutePath),
                "{text}"
            );
        }
    }

    #[test]
    fn a_host_key_alias_is_one_name_of_a_known_hosts_line() {
        for good in ["bastion.example.org", "Web_01", "2001:db8::1", "düğüm"] {
            assert!(HostKeyAlias::new(good).is_ok(), "{good}");
        }
        for bad in [
            "a b",
            "a\u{a0}b",
            "a,b",
            "*.example.org",
            "web?",
            "!web",
            "|1|salt",
            "[web]:22",
            "@revoked",
            "#web",
            "a'b",
            "a\"b",
            "a\\b",
        ] {
            assert!(
                matches!(
                    HostKeyAlias::new(bad),
                    Err(FieldProblem::InvalidCharacter { .. })
                ),
                "{bad:?}"
            );
        }
        // As many as the client of HashiCorp Vault takes (`hashivault/src/address.rs`:
        // `MAX_ADDRESS_LEN`, `MAX_PATH_LEN`), and what it adds when it writes them.
        let longest = format!("https://vault.example.org/{}", "p/".repeat(1011));
        assert_eq!(longest.len(), 2048);
        let written = longest.replacen(".org/", ".org:443/", 1);
        assert!(VaultAddress::new(written).is_ok());
        assert!(VaultAddress::new("a".repeat(VaultAddress::MAX_CHARS + 1)).is_err());
        let path = "a/".repeat(2048);
        assert!(VaultMount::new(path.trim_end_matches('/')).is_ok());
        assert!(VaultNamespace::new(format!("{path}/")).is_ok());
        assert!(VaultMount::new("a".repeat(4097)).is_err());
        assert!(VaultNamespace::new("a".repeat(4098)).is_err());
        // The longest one is within the 1,024 bytes the host-key store takes.
        assert!(HostKeyAlias::MAX_CHARS * 4 <= 1024);
    }

    #[test]
    fn debug_and_display_show_the_text_plainly() {
        let name = CredentialName::new("team-deploy").unwrap();
        assert_eq!(name.to_string(), "team-deploy");
        assert_eq!(format!("{name:?}"), "\"team-deploy\"");
    }
}
