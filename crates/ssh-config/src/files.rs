//! Where configuration files come from, and `glob(3)` over them.
//!
//! The reader asks a [`FileProvider`] for every file it needs, and each file is read once:
//! [`SystemFiles`] never waits for what it opens, checks its type and size, and finds out who could
//! have written it (`sys`: the owner and mode of the open file on Linux and macOS, the access lists
//! on Windows); nothing is opened again later. A [`MemoryFiles`] serves files held in memory (an
//! imported bundle, tests, fuzzing), the same on every system.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::paths::{Paths, Root};
use crate::{ConfigError, sys};

/// The largest configuration file read, in bytes. Real ones are a few KiB.
pub const MAX_FILE_SIZE: u64 = 1024 * 1024;
/// How deep `Include` may nest (OpenSSH 10.6p1 `READCONF_MAX_DEPTH`).
pub const MAX_INCLUDE_DEPTH: usize = 16;
/// How many different files one configuration may read, and how many times files may be
/// included in one pass over it.
pub const MAX_FILES: usize = 256;
/// How many directory entries one `Include` pattern may look at.
pub const MAX_GLOB_ENTRIES: usize = 65_536;
/// How many paths one `Include` pattern may have in hand at once, between two components
/// (`/*/.*/*` multiplies them; each is up to [`MAX_INCLUDE_PATH`] long).
pub const MAX_GLOB_PATHS: usize = 1024;
/// The longest `Include` path, after `~` is expanded (`PATH_MAX`).
pub const MAX_INCLUDE_PATH: usize = 4096;
/// The longest component of an `Include` path (`NAME_MAX`).
pub const MAX_NAME: usize = 255;
/// How many matching steps one `Include` pattern may use over the names it looks at.
const GLOB_STEPS: u64 = 1 << 24;

/// What a path holds. Its `Debug` shows how many bytes, and none of them.
#[derive(Clone, PartialEq, Eq)]
pub enum FileContent {
    /// A regular file's bytes.
    Text(Vec<u8>),
    /// A directory. `ssh` reads one named by `Include` as an empty file (`fopen` succeeds,
    /// reading fails), and so does this crate.
    Directory,
}

impl std::fmt::Debug for FileContent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(bytes) => write!(f, "Text({} bytes)", bytes.len()),
            Self::Directory => f.write_str("Directory"),
        }
    }
}

/// A file as read, with who could have written it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileData {
    /// Its content.
    pub content: FileContent,
    /// Who could have written it.
    pub access: Access,
}

/// Who could have written a file, as its system says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// The file's owner and mode (Linux, macOS).
    OwnerAndMode {
        /// The owner's user id.
        owner: u32,
        /// The mode bits (`st_mode`).
        mode: u32,
    },
    /// Judged already, by the access lists (Windows).
    Judged {
        /// Whether only the user and the administrators can write the file.
        safe: bool,
    },
}

impl Access {
    /// OpenSSH's rule for a configuration file it checks (`SSHCONF_CHECKPERM`,
    /// `read_config_file_depth`): it belongs to the system or the user `uid`, and nobody else may
    /// write it.
    pub(crate) fn is_allowed(self, uid: u32) -> bool {
        match self {
            Self::OwnerAndMode { owner, mode } => (owner == 0 || owner == uid) && mode & 0o022 == 0,
            Self::Judged { safe } => safe,
        }
    }
}

/// Where configuration files come from.
pub trait FileProvider: Send + Sync {
    /// The file at `path` (symbolic links followed, as `fopen` does), or `None` when nothing
    /// is there. Anything but a regular file or a directory, and a file larger than
    /// [`MAX_FILE_SIZE`], is an error, never waited for.
    ///
    /// # Errors
    /// [`ConfigError`] when the file cannot be read or is refused.
    fn read(&self, path: &Path) -> Result<Option<FileData>, ConfigError>;

    /// The names in the directory `path`, `.` and `..` included as `readdir` gives them, or
    /// `None` when it is not a readable directory. Reading stops past `limit` names.
    ///
    /// # Errors
    /// [`ConfigError::TooManyFiles`] when the directory has more than `limit` names.
    fn list(&self, path: &Path, limit: usize) -> Result<Option<Vec<OsString>>, ConfigError>;

    /// Whether something (even a dangling symbolic link) is at `path` (`lstat`).
    fn exists(&self, path: &Path) -> bool;

    /// The TCP port of a service name (`getservbyname`, for `Port ssh`), if known.
    fn service_port(&self, name: &str) -> Option<u16> {
        let _ = name;
        None
    }
}

/// The files of this computer.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemFiles;

impl FileProvider for SystemFiles {
    fn read(&self, path: &Path) -> Result<Option<FileData>, ConfigError> {
        sys::read(path, MAX_FILE_SIZE)
    }

    fn list(&self, path: &Path, limit: usize) -> Result<Option<Vec<OsString>>, ConfigError> {
        let mut names = vec![OsString::from("."), OsString::from("..")];
        let listed = sys::list(path, &mut |name| {
            names.push(name);
            if names.len() > limit {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })?;
        match listed {
            Some(()) if names.len() > limit => Err(ConfigError::TooManyFiles),
            Some(()) => Ok(Some(names)),
            None => Ok(None),
        }
    }

    fn exists(&self, path: &Path) -> bool {
        sys::exists(path)
    }

    fn service_port(&self, name: &str) -> Option<u16> {
        static SERVICES: OnceLock<BTreeMap<String, u16>> = OnceLock::new();
        SERVICES
            .get_or_init(|| {
                sys::services_file()
                    .and_then(|path| sys::read(&path, MAX_FILE_SIZE).ok().flatten())
                    .and_then(|file| match file.content {
                        FileContent::Text(bytes) => Some(parse_services(&bytes)),
                        FileContent::Directory => None,
                    })
                    .unwrap_or_default()
            })
            .get(name)
            .copied()
    }
}

/// The system's list of services: `name port/proto [aliases…]`; the first TCP entry of each name
/// wins.
fn parse_services(bytes: &[u8]) -> BTreeMap<String, u16> {
    let mut services = BTreeMap::new();
    for line in String::from_utf8_lossy(bytes).lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut fields = line.split_whitespace();
        let (Some(name), Some(port)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Some((port, "tcp")) = port.split_once('/') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        for name in std::iter::once(name).chain(fields) {
            services.entry(name.to_owned()).or_insert(port);
        }
    }
    services
}

/// Files held in memory: an imported bundle of files, tests and fuzzing. Directories are
/// implied by the files under them.
///
/// The same on every system: `/` and `\` both divide a path, a drive is a part like any other, and
/// names are told apart by their case.
#[derive(Debug, Clone, Default)]
pub struct MemoryFiles {
    /// By [`key`].
    files: BTreeMap<String, FileData>,
}

impl MemoryFiles {
    /// No files.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a regular file (absolute path) with its owner and mode.
    #[must_use]
    pub fn with_file(
        mut self,
        path: impl Into<PathBuf>,
        contents: impl Into<Vec<u8>>,
        owner: u32,
        mode: u32,
    ) -> Self {
        self.files.insert(
            key(&path.into()),
            FileData {
                content: FileContent::Text(contents.into()),
                access: Access::OwnerAndMode {
                    owner,
                    mode: mode | 0o100_000,
                },
            },
        );
        self
    }

    /// What is in the directory `key`, each path from there on.
    fn below(&self, key: &str) -> impl Iterator<Item = &str> {
        let folder = if key == "/" {
            key.to_owned()
        } else {
            format!("{key}/")
        };
        self.files
            .range(folder.clone()..)
            .map_while(move |(file, _)| file.strip_prefix(folder.as_str()))
    }

    fn is_directory(&self, key: &str) -> bool {
        self.below(key).next().is_some()
    }
}

impl FileProvider for MemoryFiles {
    fn read(&self, path: &Path) -> Result<Option<FileData>, ConfigError> {
        let key = key(path);
        if let Some(file) = self.files.get(&key) {
            if let FileContent::Text(bytes) = &file.content
                && u64::try_from(bytes.len()).map_or(true, |len| len > MAX_FILE_SIZE)
            {
                return Err(ConfigError::TooLarge(path.to_path_buf()));
            }
            return Ok(Some(file.clone()));
        }
        Ok(self.is_directory(&key).then_some(FileData {
            content: FileContent::Directory,
            access: Access::OwnerAndMode {
                owner: 0,
                mode: 0o040_755,
            },
        }))
    }

    fn list(&self, path: &Path, limit: usize) -> Result<Option<Vec<OsString>>, ConfigError> {
        let key = key(path);
        if !self.is_directory(&key) {
            return Ok(None);
        }
        let mut names: Vec<OsString> = vec![OsString::from("."), OsString::from("..")];
        names.extend(
            self.below(&key)
                .filter_map(|rest| rest.split('/').next())
                .map(OsString::from),
        );
        names.sort();
        names.dedup();
        if names.len() > limit {
            return Err(ConfigError::TooManyFiles);
        }
        Ok(Some(names))
    }

    fn exists(&self, path: &Path) -> bool {
        let key = key(path);
        self.files.contains_key(&key) || self.is_directory(&key)
    }
}

/// `/a//b/./c/../d` as `/a/b/d` and `C:\a\b` as `/C:/a/b`, for looking a path up in memory (no
/// symbolic links there).
fn key(path: &Path) -> String {
    let path = path.to_string_lossy();
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// `glob(3)` as OpenSSH calls it for `Include` (`GLOB_TILDE`, sorted, no `GLOB_PERIOD`):
/// `*`, `?` and `[…]` within one path component (never what divides them), a leading `.` only
/// matched by a `.`, `\` quoting the next character where it does not divide ([`Paths`]), results
/// sorted by bytes (OpenSSH leaves `LC_COLLATE` at "C"). A pattern tells capital and small letters
/// apart on Windows too, as `glob.c` of OpenSSH for Windows does; a name without one is the disk's to
/// find, in any case there. Its `glob.c` is OpenBSD's: it goes by bytes, and only `!` turns a `[…]`
/// round ([`Rules`]). `**` is two `*`, as in `glob(3)`: never recursive. `~` and `~/` are `home`, the
/// context's include home (`$HOME`, as OpenSSH's own `glob` expands it), taken as it is written:
/// nothing in it is a pattern; `~user` is refused, since looking up other users' homes is not
/// something a connection manager needs (OpenSSH would use that user's home).
///
/// Bounded: a path longer than [`MAX_INCLUDE_PATH`] or with a component longer than
/// [`MAX_NAME`] is refused (`glob` would find nothing there; refusing says why), at most
/// [`MAX_GLOB_ENTRIES`] directory entries are looked at, and matching them has a step budget.
pub(crate) fn glob(
    files: &dyn FileProvider,
    paths: &Paths,
    pattern: &str,
    home: &Path,
) -> Result<Vec<PathBuf>, ConfigError> {
    let bad = || ConfigError::BadInclude(Some(crate::excerpt(pattern)));
    let (root, rest) = match paths.root(pattern, home) {
        Root::Folder(root, rest) => (root, rest),
        // Checked like any other, so that what is refused does not hang on where it leads.
        Root::Nowhere => (OsString::new(), pattern),
        Root::Refused => return Err(bad()),
    };
    // With the divider between them, where the folder does not end in one.
    let divided = root
        .as_encoded_bytes()
        .last()
        .is_none_or(|&last| paths.divides(char::from(last)));
    let length = root.len().saturating_add(rest.len());
    if length.saturating_add(usize::from(!divided)) > MAX_INCLUDE_PATH {
        return Err(bad());
    }
    let components: Vec<&str> = rest.split(|c: char| paths.divides(c)).collect();
    if components
        .iter()
        .any(|component| component.len() > MAX_NAME)
    {
        return Err(bad());
    }
    if root.is_empty() {
        return Ok(Vec::new());
    }
    let mut candidates = vec![PathBuf::from(root)];
    let mut looked_at = 0usize;
    let mut steps = 0u64;
    let last = components
        .iter()
        .rposition(|component| !component.is_empty())
        .unwrap_or(0);
    for (index, component) in components.iter().enumerate() {
        if component.is_empty() {
            // `a//b` and a trailing `/`: nothing to match.
            continue;
        }
        let mut next = Vec::new();
        if has_magic(component.as_bytes()) {
            let compiled = Compiled::new(component, Rules::of(paths));
            for directory in &candidates {
                let limit = MAX_GLOB_ENTRIES.saturating_sub(looked_at);
                let Some(mut names) = files.list(directory, limit)? else {
                    continue;
                };
                looked_at = looked_at.saturating_add(names.len());
                if looked_at > MAX_GLOB_ENTRIES {
                    return Err(ConfigError::TooManyFiles);
                }
                names.sort();
                for name in names {
                    let cost = u64::try_from(name.len().saturating_add(1))
                        .unwrap_or(u64::MAX)
                        .saturating_mul(
                            u64::try_from(component.len().saturating_add(1)).unwrap_or(u64::MAX),
                        );
                    steps = steps.saturating_add(cost);
                    if steps > GLOB_STEPS {
                        return Err(ConfigError::TooComplex);
                    }
                    if compiled.matches(&name) {
                        next.push(paths.join(directory, &name));
                    }
                }
            }
        } else {
            let literal = unescape(component);
            for directory in &candidates {
                let path = paths.join(directory, OsStr::new(&literal));
                if index != last || files.exists(&path) {
                    next.push(path);
                }
            }
        }
        if next.len() > MAX_GLOB_PATHS {
            return Err(ConfigError::TooManyFiles);
        }
        candidates = next;
        if candidates.is_empty() {
            break;
        }
    }
    if components.iter().all(|component| component.is_empty()) {
        candidates.retain(|path| files.exists(path));
    }
    let bytes = |path: &PathBuf| path.as_os_str().as_encoded_bytes().to_vec();
    candidates.sort_by_cached_key(bytes);
    Ok(candidates)
}

/// Whether a component is a pattern, as glibc's `__glob_pattern_type` decides: an unquoted
/// `*` or `?`, or a `[` with a `]` after it.
fn has_magic(component: &[u8]) -> bool {
    let mut bracket = false;
    let mut i = 0;
    while i < component.len() {
        match component[i] {
            b'\\' if i + 1 < component.len() => i += 2,
            b'*' | b'?' => return true,
            b'[' => {
                bracket = true;
                i += 1;
            }
            b']' if bracket => return true,
            _ => i += 1,
        }
    }
    false
}

/// A component without the `\` before quoted characters. Where `\` divides, none is left in it.
fn unescape(component: &str) -> String {
    let mut out = String::with_capacity(component.len());
    let mut chars = component.chars();
    while let Some(c) = chars.next() {
        // One at the end stands for itself.
        match c {
            '\\' => out.push(chars.next().unwrap_or(c)),
            c => out.push(c),
        }
    }
    out
}

/// Whose matching is followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rules {
    /// glibc's `fnmatch`: characters, and `!` or `^` turns a `[…]` round.
    Glibc,
    /// OpenSSH's own `glob.c`, which it uses on Windows (`g_Ctoc`, `match`): bytes, ASCII classes,
    /// and only `!` turns a `[…]` round.
    OpenSsh,
}

impl Rules {
    fn of(paths: &Paths) -> Self {
        match paths {
            Paths::Windows { .. } => Self::OpenSsh,
            Paths::Unix | Paths::AnySystem => Self::Glibc,
        }
    }
}

/// One component of a pattern, decoded once for every name it is matched against.
struct Compiled<'a> {
    text: &'a str,
    rules: Rules,
    /// The pattern as UTF-8 characters.
    chars: Vec<char>,
    /// The pattern a byte per character, for names that are not UTF-8.
    raw: Vec<char>,
}

impl<'a> Compiled<'a> {
    fn new(text: &'a str, rules: Rules) -> Self {
        Self {
            text,
            rules,
            chars: text.chars().collect(),
            raw: text.bytes().map(char::from).collect(),
        }
    }

    /// `fnmatch(3)` with `FNM_PERIOD` for one file name (names are matched as UTF-8 characters when
    /// they are UTF-8, as glibc does in OpenSSH's UTF-8 `LC_CTYPE`, else by bytes).
    fn matches(&self, name: &OsStr) -> bool {
        // A leading dot is matched only by a literal dot.
        let dotted = self.text.starts_with('.') || self.text.starts_with("\\.");
        if name.as_encoded_bytes().first() == Some(&b'.') && !dotted {
            return false;
        }
        let Some(name) = name.to_str().filter(|_| self.rules == Rules::Glibc) else {
            let name: Vec<char> = name
                .as_encoded_bytes()
                .iter()
                .map(|&b| char::from(b))
                .collect();
            return matches(&self.raw, &name, self.rules);
        };
        let chars: Vec<char> = name.chars().collect();
        matches(&self.chars, &chars, self.rules)
    }
}

#[cfg(test)]
fn fnmatch(pattern: &str, name: &str) -> bool {
    Compiled::new(pattern, Rules::Glibc).matches(OsStr::new(name))
}

/// Wildcard matching with backtracking over the last `*` (linear in practice).
fn matches(pattern: &[char], name: &[char], rules: Rules) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pattern.len() {
            match pattern[p] {
                '*' => {
                    star = Some((p, n));
                    p += 1;
                    continue;
                }
                '?' => {
                    p += 1;
                    n += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, end)) = bracket(pattern, p, name[n], rules) {
                        if matched {
                            p = end;
                            n += 1;
                            continue;
                        }
                    } else if name[n] == '[' {
                        // An unclosed `[` is itself.
                        p += 1;
                        n += 1;
                        continue;
                    }
                }
                '\\' if p + 1 < pattern.len() => {
                    if pattern[p + 1] == name[n] {
                        p += 2;
                        n += 1;
                        continue;
                    }
                }
                c => {
                    if c == name[n] {
                        p += 1;
                        n += 1;
                        continue;
                    }
                }
            }
        }
        match star {
            Some((star_p, star_n)) => {
                p = star_p + 1;
                n = star_n + 1;
                star = Some((star_p, star_n + 1));
            }
            None => return false,
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

/// A bracket expression at `pattern[start]` (`[`): whether `c` matches it, and where it ends;
/// `None` when it is not closed.
fn bracket(pattern: &[char], start: usize, c: char, rules: Rules) -> Option<(bool, usize)> {
    let mut i = start + 1;
    let negated = match pattern.get(i) {
        Some('!') => true,
        Some('^') => rules == Rules::Glibc,
        _ => false,
    };
    if negated {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    loop {
        let &current = pattern.get(i)?;
        if current == ']' && !first {
            return Some((matched != negated, i + 1));
        }
        first = false;
        if current == '[' && pattern.get(i + 1) == Some(&':') {
            let close = (i + 2..pattern.len().saturating_sub(1))
                .find(|&j| pattern[j] == ':' && pattern[j + 1] == ']')?;
            let class: String = pattern[i + 2..close].iter().collect();
            // A byte above ASCII is in none of OpenSSH's classes.
            matched |= (rules == Rules::Glibc || c.is_ascii()) && in_class(&class, c);
            i = close + 2;
            continue;
        }
        let low = if current == '\\' {
            i += 1;
            *pattern.get(i)?
        } else {
            current
        };
        if pattern.get(i + 1) == Some(&'-') && pattern.get(i + 2).is_some_and(|&h| h != ']') {
            let mut high_at = i + 2;
            if pattern[high_at] == '\\' {
                high_at += 1;
            }
            let &high = pattern.get(high_at)?;
            matched |= low <= c && c <= high;
            i = high_at + 1;
        } else {
            matched |= low == c;
            i += 1;
        }
    }
}

fn in_class(class: &str, c: char) -> bool {
    match class {
        "alnum" => c.is_alphanumeric(),
        "alpha" => c.is_alphabetic(),
        "blank" => c == ' ' || c == '\t',
        "cntrl" => c.is_control(),
        "digit" => c.is_ascii_digit(),
        "graph" => !c.is_whitespace() && !c.is_control() && c != ' ',
        "lower" => c.is_lowercase(),
        "print" => !c.is_control(),
        "punct" => c.is_ascii_punctuation(),
        "space" => c.is_whitespace(),
        "upper" => c.is_uppercase(),
        "xdigit" => c.is_ascii_hexdigit(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> MemoryFiles {
        let mut files = MemoryFiles::new();
        for name in [
            "/h/.ssh/config.d/10-a.conf",
            "/h/.ssh/config.d/20-b.conf",
            "/h/.ssh/config.d/.hidden.conf",
            "/h/.ssh/config.d/sub/30-c.conf",
            "/h/.ssh/x[1].conf",
            "/h/.ssh/star*.conf",
            "/etc/ssh/ssh_config.d/50-redhat.conf",
        ] {
            files = files.with_file(name, "", 1000, 0o600);
        }
        files
    }

    fn names(pattern: &str) -> Vec<String> {
        found(&tree(), &Paths::Unix, pattern, "/h")
    }

    fn found(files: &MemoryFiles, paths: &Paths, pattern: &str, home: &str) -> Vec<String> {
        glob(files, paths, pattern, Path::new(home))
            .unwrap()
            .into_iter()
            .map(|path| path.to_str().unwrap().to_owned())
            .collect()
    }

    fn glob_here(files: &MemoryFiles, pattern: &str) -> Result<Vec<PathBuf>, ConfigError> {
        glob(files, &Paths::Unix, pattern, Path::new("/h"))
    }

    fn windows() -> Paths {
        Paths::Windows {
            program_data: Some(r"C:\ProgramData".to_owned()),
        }
    }

    #[test]
    fn glob_as_glob3() {
        assert_eq!(
            names("~/.ssh/config.d/*.conf"),
            ["/h/.ssh/config.d/10-a.conf", "/h/.ssh/config.d/20-b.conf"]
        );
        // `.*` matches `.` and `..` too, as `readdir` lists them.
        assert_eq!(
            names("~/.ssh/config.d/.*"),
            [
                "/h/.ssh/config.d/.",
                "/h/.ssh/config.d/..",
                "/h/.ssh/config.d/.hidden.conf"
            ]
        );
        assert_eq!(
            tree()
                .read(Path::new("/h/.ssh/config.d/.."))
                .unwrap()
                .unwrap()
                .content,
            FileContent::Directory
        );
        assert_eq!(
            names("~/.ssh/config.d/*"),
            [
                "/h/.ssh/config.d/10-a.conf",
                "/h/.ssh/config.d/20-b.conf",
                "/h/.ssh/config.d/sub"
            ]
        );
        // `**` is not recursive.
        assert_eq!(names("/h/**/30-c.conf"), Vec::<String>::new());
        assert_eq!(
            names("/h/.ssh/*/*/30-c.conf"),
            ["/h/.ssh/config.d/sub/30-c.conf"]
        );
        assert_eq!(
            names("/h/.ssh/config.d/[12]0-?.conf"),
            ["/h/.ssh/config.d/10-a.conf", "/h/.ssh/config.d/20-b.conf"]
        );
        assert_eq!(
            names("/h/.ssh/config.d/[!1]0-*"),
            ["/h/.ssh/config.d/20-b.conf"]
        );
        assert_eq!(
            names("/h/.ssh/config.d/[[:digit:]]0-a.conf"),
            ["/h/.ssh/config.d/10-a.conf"]
        );
        assert_eq!(names("/h/.ssh/x\\[1\\].conf"), ["/h/.ssh/x[1].conf"]);
        assert_eq!(names("/h/.ssh/star\\*.conf"), ["/h/.ssh/star*.conf"]);
        assert_eq!(names("/h/.ssh/missing.conf"), Vec::<String>::new());
        assert_eq!(
            names("/etc/ssh/ssh_config.d/*.conf"),
            ["/etc/ssh/ssh_config.d/50-redhat.conf"]
        );
        assert!(glob_here(&tree(), "~bob/x").is_err());
        assert!(glob_here(&tree(), "relative/x").is_err());
    }

    #[test]
    fn the_home_folder_is_no_pattern() {
        let files = MemoryFiles::new()
            .with_file("/h[1]/.ssh/a.conf", "", 1000, 0o600)
            .with_file("/h1/.ssh/b.conf", "", 1000, 0o600);
        assert_eq!(
            found(&files, &Paths::Unix, "~/.ssh/*.conf", "/h[1]"),
            ["/h[1]/.ssh/a.conf"]
        );
    }

    fn windows_tree() -> MemoryFiles {
        [
            r"C:\Users\alice\.ssh\conf.d\10-a.conf",
            r"C:\Users\alice\.ssh\conf.d\20-B.CONF",
            r"C:\ProgramData\ssh\ssh_config.d\site.conf",
            r"D:\work\x[1].conf",
        ]
        .into_iter()
        .fold(MemoryFiles::new(), |files, path| {
            files.with_file(path, "", 1000, 0o600)
        })
    }

    #[test]
    fn glob_as_windows_has_it() {
        let found = |pattern: &str| found(&windows_tree(), &windows(), pattern, r"C:\Users\alice");
        let small = r"C:\Users\alice\.ssh\conf.d\10-a.conf";
        let capital = r"C:\Users\alice\.ssh\conf.d\20-B.CONF";
        for pattern in [
            "~/.ssh/conf.d/*.conf",
            r"~\.ssh\conf.d\*.conf",
            r"C:\Users\alice\.ssh\conf.d\*.conf",
            r"\Users\alice\.ssh\conf.d\*.conf",
            r"~\.ssh\conf.d\[12]0-[ab].conf",
        ] {
            assert_eq!(found(pattern), [small], "{pattern}");
        }
        // A pattern tells capital and small letters apart, as `ssh` does there.
        assert_eq!(found(r"~\.ssh/conf.d\*.CONF"), [capital]);
        assert!(found(r"~\.ssh/conf.d\*.Conf").is_empty());
        assert_eq!(found(r"~\.ssh\conf.d\*"), [small, capital]);
        assert_eq!(
            found(r"__PROGRAMDATA__\ssh\ssh_config.d\*"),
            [r"C:\ProgramData\ssh\ssh_config.d\site.conf"]
        );
        // `\` divides and quotes nothing, as in OpenSSH for Windows.
        assert!(found(r"D:\work\x\[1\].conf").is_empty());
        assert!(found(r"D:\work\x[1].conf").is_empty());
        assert_eq!(found(r"D:\work\x[[]1].conf"), [r"D:\work\x[1].conf"]);
        for refused in [
            r"\\server.example.com\share\*",
            "//x/y",
            r"\\.\pipe\*",
            "C:x",
        ] {
            assert!(
                matches!(
                    glob(
                        &windows_tree(),
                        &windows(),
                        refused,
                        Path::new(r"C:\Users\alice")
                    ),
                    Err(ConfigError::BadInclude(Some(_)))
                ),
                "{refused}"
            );
        }
    }

    #[test]
    fn files_that_came_along_are_found_however_their_path_is_written() {
        let found = |pattern: &str, home: &str| {
            let files = MemoryFiles::new()
                .with_file(format!("{home}/.ssh/conf.d/a.conf"), "", 1000, 0o600)
                .with_file(r"C:\keys\b.conf", "", 1000, 0o600);
            found(&files, &Paths::AnySystem, pattern, home).len()
        };
        for home in ["/home/alice", r"C:\Users\alice"] {
            for pattern in [
                "~/.ssh/conf.d/*",
                r"~\.ssh\conf.d\*.conf",
                "C:/keys/*",
                r"C:\keys\b.conf",
            ] {
                assert_eq!(found(pattern, home), 1, "{pattern} {home}");
            }
            for nothing in [
                // Names are as they are written.
                "~/.ssh/conf.d/*.CONF",
                r"\\server.example.com\share\*",
                r"\\.\pipe\x",
                "__PROGRAMDATA__/ssh/*",
                "C:keys",
            ] {
                assert_eq!(found(nothing, home), 0, "{nothing} {home}");
            }
        }
    }

    #[test]
    fn paths_in_memory_are_the_same_however_they_are_written() {
        for (path, expected) in [
            ("/a//b/./c/../d", "/a/b/d"),
            (r"C:\a\b", "/C:/a/b"),
            ("C:/a/b/", "/C:/a/b"),
            ("/../..", "/"),
        ] {
            assert_eq!(key(Path::new(path)), expected, "{path}");
        }
        let files = tree();
        assert!(files.exists(Path::new("/")) && files.exists(Path::new("/h")));
        // A name that starts alike is no folder above it.
        assert!(!files.exists(Path::new("/h/.ss")));
        let names = files.list(Path::new("/h/.ssh/config.d"), 100);
        assert_eq!(names.unwrap().unwrap().len(), 6);
    }

    #[test]
    fn magic_as_glibc_decides_it() {
        assert!(has_magic(b"a*"));
        assert!(has_magic(b"a?"));
        assert!(has_magic(b"a[b]"));
        // A `[` with no `]` after it is a plain character.
        assert!(!has_magic(b"a[b"));
        assert!(!has_magic(b"a]b["));
        assert!(!has_magic(b"a\\*"));
        assert!(!has_magic(b"a\\"));
        let files = tree().with_file("/h/.ssh/x[2", "", 1000, 0o600);
        let found = glob_here(&files, "~/.ssh/x[2").unwrap();
        assert_eq!(found, [PathBuf::from("/h/.ssh/x[2")]);
    }

    #[test]
    fn include_paths_are_bounded() {
        let long = format!("/{}", "a/".repeat(MAX_INCLUDE_PATH / 2));
        assert!(matches!(
            glob_here(&tree(), &long),
            Err(ConfigError::BadInclude(_))
        ));
        let component = format!("/d/{}*", "x".repeat(MAX_NAME));
        assert!(matches!(
            glob_here(&tree(), &component),
            Err(ConfigError::BadInclude(_))
        ));
        // Components that multiply the paths in hand (`.*` matches `.` and `..`) stop at
        // `MAX_GLOB_PATHS`, not at 3^n paths of up to 4 KiB each.
        let deep = format!("/h/.ssh{}", "/.*".repeat(12));
        assert!(matches!(
            glob_here(&tree(), &deep),
            Err(ConfigError::TooManyFiles)
        ));
        // A directory with more names than may be looked at stops the listing.
        let mut big = MemoryFiles::new();
        for index in 0..10 {
            big = big.with_file(format!("/d/{index}"), "", 1000, 0o600);
        }
        assert!(matches!(
            big.list(Path::new("/d"), 5),
            Err(ConfigError::TooManyFiles)
        ));
        let dir = std::env::temp_dir();
        assert!(matches!(
            SystemFiles.list(&dir, 1),
            Err(ConfigError::TooManyFiles)
        ));
    }

    #[test]
    fn fnmatch_rules() {
        for (pattern, name, expected) in [
            ("*", "a", true),
            ("*", ".a", false),
            (".*", ".a", true),
            ("\\.*", ".a", true),
            ("?", ".", false),
            ("a*b*c", "axxbyyc", true),
            ("a*b*c", "axxbyy", false),
            ("[a-c]x", "bx", true),
            ("[a-c]x", "dx", false),
            ("[]]", "]", true),
            ("[!]]", "a", true),
            ("[", "[", true),
            ("[ab", "[ab", true),
            ("é?", "éa", true),
            ("?", "é", true),
        ] {
            assert_eq!(fnmatch(pattern, name), expected, "{pattern} {name}");
        }
    }

    #[test]
    fn patterns_on_windows_go_by_bytes() {
        let fnmatch =
            |pattern, name| Compiled::new(pattern, Rules::OpenSsh).matches(OsStr::new(name));
        for (pattern, name, expected) in [
            ("[!a]x", "bx", true),
            ("[!a]x", "ax", false),
            // `^` is a character like any other.
            ("[^a]x", "bx", false),
            ("[^a]x", "ax", true),
            ("[^a]x", "^x", true),
            // `\u{e9}` is two bytes.
            ("?", "\u{e9}", false),
            ("??", "\u{e9}", true),
            ("*", "\u{e9}", true),
            ("\u{e9}*", "\u{e9}a", true),
            ("[[:alpha:]]*", "\u{e9}", false),
            ("[[:alpha:]]", "a", true),
            ("A*", "ab", false),
        ] {
            assert_eq!(fnmatch(pattern, name), expected, "{pattern} {name}");
        }
        let files = windows_tree();
        let found = |pattern: &str| found(&files, &windows(), pattern, r"C:\Users\alice").len();
        assert_eq!(found(r"~\.ssh\conf.d\[!2]0-*"), 1);
        assert_eq!(found(r"~\.ssh\conf.d\[^2]0-*"), 1, "20-B.CONF alone");
        assert_eq!(found(r"~\.ssh\conf.d\[^3]0-*"), 0);
    }

    #[test]
    fn services_are_read() {
        let services =
            parse_services(b"ssh 22/tcp # The Secure Shell\nssh 22/udp\nhttp 80/tcp www\n");
        assert_eq!(services.get("ssh"), Some(&22));
        assert_eq!(services.get("www"), Some(&80));
    }

    #[test]
    fn the_systems_services_are_known() {
        assert_eq!(SystemFiles.service_port("ssh"), Some(22));
        assert_eq!(SystemFiles.service_port("no-such-service"), None);
    }

    #[test]
    fn files_of_this_computer_are_read_within_their_bounds() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            SystemFiles.read(dir.path()).unwrap().unwrap().content,
            FileContent::Directory
        ));
        assert_eq!(SystemFiles.read(&dir.path().join("missing")).unwrap(), None);
        let big = dir.path().join("big");
        std::fs::write(
            &big,
            vec![b'#'; usize::try_from(MAX_FILE_SIZE).unwrap() + 1],
        )
        .unwrap();
        assert!(matches!(
            SystemFiles.read(&big),
            Err(ConfigError::TooLarge(_))
        ));
    }

    #[test]
    fn who_may_have_written_a_file() {
        let unix = |owner, mode| Access::OwnerAndMode { owner, mode };
        assert!(unix(1000, 0o600).is_allowed(1000) && unix(0, 0o644).is_allowed(1000));
        for refused in [unix(1001, 0o600), unix(1000, 0o620), unix(0, 0o602)] {
            assert!(!refused.is_allowed(1000), "{refused:?}");
        }
        assert!(Access::Judged { safe: true }.is_allowed(1));
        assert!(!Access::Judged { safe: false }.is_allowed(1));
    }
}
