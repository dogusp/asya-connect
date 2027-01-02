//! The types of the single values: their bounds, their defaults, and how each is written.
//!
//! `crates/state` keeps some of them for one connection ("as in Settings" until it has one).

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use asya_connect_model::{
    CredentialKind, FieldName, KeyPath, KvPath, Name, SourceId, UserName, VaultAddress, VaultMount,
    VaultNamespace, VaultRole, is_plain_line,
};
use toml_edit::{Item, Value};

use crate::error::{InvalidValue, ProblemKind, ServerNotUnderstood};

/// A value with a form in the file.
pub(crate) trait Setting: Clone + PartialEq {
    /// Reads it.
    fn read(item: &Item) -> Result<Self, ProblemKind>;
    /// Writes it; `None` when it has no form there. (Not asked of a default: that has no key.)
    fn write(&self) -> Option<Value>;
    /// What holds when it cannot be read, where the default would be less careful.
    fn unreadable() -> Option<Self> {
        None
    }
}

/// The text of an item, which should be `expected`.
pub(crate) fn text<'a>(item: &'a Item, expected: &'static str) -> Result<&'a str, ProblemKind> {
    item.as_str().ok_or(ProblemKind::WrongType { expected })
}

fn whole<T: TryFrom<i64>>(item: &Item, error: InvalidValue) -> Result<T, ProblemKind> {
    let number = item.as_integer().ok_or(ProblemKind::WrongType {
        expected: "a whole number",
    })?;
    Ok(T::try_from(number).map_err(|_| error)?)
}

impl Setting for bool {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        item.as_bool().ok_or(ProblemKind::WrongType {
            expected: "true or false",
        })
    }

    fn write(&self) -> Option<Value> {
        Some(Value::from(*self))
    }
}

/// What may be left out: no key is `None`.
impl<T: Setting> Setting for Option<T> {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        T::read(item).map(Some)
    }

    fn write(&self) -> Option<Value> {
        self.as_ref()?.write()
    }
}

/// A setting that may be left out, where its default would be another place than the one somebody wrote
/// down: what cannot be read is then not taken for what was never said.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Choice<T> {
    /// Nothing is set.
    #[default]
    Default,
    /// This.
    Set(T),
    /// The file says something that cannot be read. Nothing goes to the server then.
    NotUnderstood,
}

impl<T> Choice<T> {
    /// What is set, if anything.
    ///
    /// # Errors
    /// What is there cannot be read.
    pub fn get(&self) -> Result<Option<&T>, ServerNotUnderstood> {
        match self {
            Self::Default => Ok(None),
            Self::Set(value) => Ok(Some(value)),
            Self::NotUnderstood => Err(ServerNotUnderstood),
        }
    }
}

impl<T: Setting> Setting for Choice<T> {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        T::read(item).map(Self::Set)
    }

    fn write(&self) -> Option<Value> {
        match self {
            Self::Set(value) => value.write(),
            Self::Default | Self::NotUnderstood => None,
        }
    }

    fn unreadable() -> Option<Self> {
        Some(Self::NotUnderstood)
    }
}

macro_rules! text_settings {
    ($($name:ty),* $(,)?) => {
        $(impl Setting for $name {
            fn read(item: &Item) -> Result<Self, ProblemKind> {
                Ok(Self::new(text(item, "text in quotes")?)?)
            }

            fn write(&self) -> Option<Value> {
                Some(Value::from(self.as_str()))
            }
        })*
    };
}

text_settings!(
    UserName,
    VaultAddress,
    VaultMount,
    VaultNamespace,
    VaultRole,
    SchemeName,
    Name,
    KeyPath,
    KvPath,
    FieldName
);

impl Setting for CredentialKind {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        word(item, Self::ALL, Self::word)
    }

    fn write(&self) -> Option<Value> {
        Some(Value::from(self.word()))
    }
}

impl Setting for SourceId {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        Ok(Self::parse(text(item, "an id in quotes")?)?)
    }

    fn write(&self) -> Option<Value> {
        Some(Value::from(self.to_string()))
    }
}

/// A choice written as a word. The first one is the default.
macro_rules! words {
    ($(
        $(#[$doc:meta])*
        $name:ident { $(#[$first_doc:meta])* $first:ident = $first_word:literal,
            $($(#[$other_doc:meta])* $other:ident = $other_word:literal,)* }
    )*) => {$(
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
        pub enum $name {
            $(#[$first_doc])*
            #[default]
            $first,
            $($(#[$other_doc])* $other,)*
        }

        impl $name {
            /// Every choice, the default first.
            pub const ALL: &'static [Self] = &[Self::$first, $(Self::$other),*];

            /// Its word in the file.
            pub const fn word(self) -> &'static str {
                match self {
                    Self::$first => $first_word,
                    $(Self::$other => $other_word,)*
                }
            }
        }

        impl Setting for $name {
            fn read(item: &Item) -> Result<Self, ProblemKind> {
                word(item, Self::ALL, Self::word)
            }

            fn write(&self) -> Option<Value> {
                Some(Value::from(self.word()))
            }
        }
    )*};
}
/// The one of `all` whose word the item is.
fn word<T: Copy>(item: &Item, all: &[T], word: fn(T) -> &'static str) -> Result<T, ProblemKind> {
    let found = text(item, "a word in quotes")?;
    all.iter()
        .copied()
        .find(|one| word(*one) == found)
        .ok_or_else(|| ProblemKind::UnknownWord {
            words: all
                .iter()
                .map(|one| format!("\"{}\"", word(*one)))
                .collect::<Vec<_>>()
                .join(", "),
        })
}

words! {
    /// How good the picture of a remote screen is.
    Picture {
        /// As the line allows.
        Automatic = "automatic",
        /// The best, whatever it takes.
        Best = "best",
        /// As little data as can be.
        LeastData = "least-data",
    }

    /// What happens when a downloaded file's name is already taken. Replacing is never a standing
    /// choice (DESIGN "The editor's Files page").
    NameClash {
        /// Ask.
        Ask = "ask",
        /// Keep both, numbering the new one.
        KeepBoth = "keep-both",
        /// Skip the file.
        Skip = "skip",
    }

    /// The terminal cursor's shape.
    CursorShape {
        /// A filled block.
        Block = "block",
        /// A thin vertical bar.
        Bar = "bar",
        /// A line under the character.
        Underline = "underline",
    }

    /// What the terminal bell does.
    Bell {
        /// A bell on the tab until the tab is looked at.
        MarkTab = "mark-tab",
        /// A sound.
        Sound = "sound",
        /// Nothing.
        Off = "off",
    }

    /// Light or dark.
    Theme {
        /// As the system.
        System = "system",
        /// Light.
        Light = "light",
        /// Dark.
        Dark = "dark",
    }

    /// How strong text and edges are.
    Contrast {
        /// As the system.
        System = "system",
        /// Stronger.
        More = "more",
    }

    /// How much moves.
    Movement {
        /// As the system.
        System = "system",
        /// No sliding and no turning rings.
        Less = "less",
        /// All of it, whatever the system says.
        Full = "full",
    }

    /// The size of the interface. The terminal's text has its own.
    UiSize {
        /// As the system.
        System = "system",
        /// 110 %.
        Percent110 = "110%",
        /// 125 %.
        Percent125 = "125%",
        /// 150 %.
        Percent150 = "150%",
        /// 175 %.
        Percent175 = "175%",
        /// 200 %.
        Percent200 = "200%",
    }

    /// How the user signs in to HashiCorp Vault or OpenBao.
    VaultSignIn {
        /// In the browser.
        Oidc = "oidc",
        /// With the company's user name and password (LDAP).
        Ldap = "ldap",
        /// With a user name and password of its own.
        UserPass = "userpass",
        /// With a token that is pasted.
        Token = "token",
    }
}

impl UiSize {
    /// The size in percent; `None` for the system's.
    pub const fn percent(self) -> Option<u16> {
        match self {
            Self::System => None,
            Self::Percent110 => Some(110),
            Self::Percent125 => Some(125),
            Self::Percent150 => Some(150),
            Self::Percent175 => Some(175),
            Self::Percent200 => Some(200),
        }
    }
}

/// How long a connection waits for an answer: 5 to 120 seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectTimeout(u8);

impl ConnectTimeout {
    /// The shortest, in seconds.
    pub const MIN: u8 = 5;
    /// The longest, in seconds.
    pub const MAX: u8 = 120;

    /// A number of seconds, checked.
    pub fn new(seconds: u8) -> Result<Self, InvalidValue> {
        if (Self::MIN..=Self::MAX).contains(&seconds) {
            Ok(Self(seconds))
        } else {
            Err(InvalidValue::ConnectTimeout)
        }
    }

    /// The seconds.
    pub fn seconds(self) -> u8 {
        self.0
    }

    /// The time.
    pub fn duration(self) -> Duration {
        Duration::from_secs(self.0.into())
    }
}

impl Default for ConnectTimeout {
    /// 15 seconds.
    fn default() -> Self {
        Self(15)
    }
}

impl Setting for ConnectTimeout {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        Ok(Self::new(whole(item, InvalidValue::ConnectTimeout)?)?)
    }

    fn write(&self) -> Option<Value> {
        Some(Value::from(i64::from(self.0)))
    }
}

/// The size of the terminal's text in logical pixels, as DESIGN gives every size: 6 to 72.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FontSize(u8);

impl FontSize {
    /// The smallest size.
    pub const MIN: u8 = 6;
    /// The largest size.
    pub const MAX: u8 = 72;

    /// A size in logical pixels, checked.
    pub fn new(pixels: u8) -> Result<Self, InvalidValue> {
        if (Self::MIN..=Self::MAX).contains(&pixels) {
            Ok(Self(pixels))
        } else {
            Err(InvalidValue::FontSize)
        }
    }

    /// The size in logical pixels.
    pub fn pixels(self) -> u8 {
        self.0
    }
}

impl Default for FontSize {
    /// 13 pixels.
    fn default() -> Self {
        Self(13)
    }
}

impl Setting for FontSize {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        Ok(Self::new(whole(item, InvalidValue::FontSize)?)?)
    }

    fn write(&self) -> Option<Value> {
        Some(Value::from(i64::from(self.0)))
    }
}

/// How many lines a terminal keeps above the screen: 0 to 100,000 (DESIGN "The editor's
/// Terminal page": Alacritty's maximum).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Scrollback(u32);

impl Scrollback {
    /// The most lines.
    pub const MAX: u32 = 100_000;

    /// A number of lines, checked.
    pub fn new(lines: u32) -> Result<Self, InvalidValue> {
        if lines <= Self::MAX {
            Ok(Self(lines))
        } else {
            Err(InvalidValue::Scrollback)
        }
    }

    /// The number of lines.
    pub fn lines(self) -> u32 {
        self.0
    }
}

impl Default for Scrollback {
    /// 10,000 lines.
    fn default() -> Self {
        Self(10_000)
    }
}

impl Setting for Scrollback {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        Ok(Self::new(whole(item, InvalidValue::Scrollback)?)?)
    }

    fn write(&self) -> Option<Value> {
        Some(Value::from(i64::from(self.0)))
    }
}

/// The name of a terminal colour scheme: 1 to 64 characters on one line, no spaces at its ends. One
/// that is not there (any more) is for the terminal to say and to replace by its own.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemeName(String);

impl SchemeName {
    /// The most characters.
    pub const MAX_CHARS: usize = 64;

    /// A name, checked.
    pub fn new(name: impl Into<String>) -> Result<Self, InvalidValue> {
        let name = name.into();
        let count = name.chars().count();
        if count == 0 || count > Self::MAX_CHARS || name.trim() != name || !is_plain_line(&name) {
            return Err(InvalidValue::SchemeName);
        }
        Ok(Self(name))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Our own scheme for a light window.
    pub(crate) fn light() -> Self {
        Self("Graphite light".to_owned())
    }

    /// Our own scheme for a dark window.
    pub(crate) fn dark() -> Self {
        Self("Graphite dark".to_owned())
    }
}

/// A full path of at most 4,096 bytes without a zero byte. What is there is looked at when it is used.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FullPath(PathBuf);

impl fmt::Debug for FullPath {
    /// Without the path, which can hold the user's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FullPath(..)")
    }
}

impl FullPath {
    /// The longest, in bytes (Linux `PATH_MAX`); on Windows counted as UTF-8.
    pub const MAX_BYTES: usize = 4096;

    /// A path, checked.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, InvalidValue> {
        let path = path.into();
        let bytes = path.as_os_str().as_encoded_bytes();
        if !path.is_absolute() || bytes.len() > Self::MAX_BYTES || bytes.contains(&0) {
            return Err(InvalidValue::Path);
        }
        Ok(Self(path))
    }

    /// The path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

impl Setting for FullPath {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        Ok(Self::new(text(item, "a full path in quotes")?)?)
    }

    fn write(&self) -> Option<Value> {
        self.0.to_str().map(Value::from)
    }
}

/// Where SFTP downloads go.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub enum DownloadFolder {
    /// The user's Downloads folder.
    #[default]
    Downloads,
    /// Ask every time, in the file chooser.
    AskEveryTime,
    /// This folder.
    Folder(FullPath),
}

impl Setting for DownloadFolder {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        match text(item, "\"downloads\", \"ask\" or a full path in quotes")? {
            "downloads" => Ok(Self::Downloads),
            "ask" => Ok(Self::AskEveryTime),
            path => Ok(Self::Folder(FullPath::new(path)?)),
        }
    }

    fn write(&self) -> Option<Value> {
        match self {
            Self::Downloads => Some("downloads".into()),
            Self::AskEveryTime => Some("ask".into()),
            Self::Folder(path) => path.write(),
        }
    }
}

/// When the vault locks by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockAfter {
    /// After this long without use, in minutes: made by [`LockAfter::minutes`].
    Minutes(LockMinutes),
    /// Not by time.
    Never,
}

/// 1 to 1,440 minutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LockMinutes(u16);

impl LockAfter {
    /// The longest time, in minutes: a day.
    pub const MAX_MINUTES: u16 = 24 * 60;

    /// A number of minutes, checked. The window offers 1, 5, 15, 30 and 60.
    pub fn minutes(minutes: u16) -> Result<Self, InvalidValue> {
        if (1..=Self::MAX_MINUTES).contains(&minutes) {
            Ok(Self::Minutes(LockMinutes(minutes)))
        } else {
            Err(InvalidValue::LockAfter)
        }
    }

    /// How long without use; `None` for never.
    pub fn duration(self) -> Option<Duration> {
        match self {
            Self::Minutes(LockMinutes(minutes)) => {
                Some(Duration::from_secs(u64::from(minutes) * 60))
            }
            Self::Never => None,
        }
    }
}

impl Default for LockAfter {
    /// 15 minutes.
    fn default() -> Self {
        Self::Minutes(LockMinutes(15))
    }
}

impl Setting for LockAfter {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        if item.as_str() == Some("never") {
            return Ok(Self::Never);
        }
        if !item.is_integer() {
            return Err(ProblemKind::WrongType {
                expected: "a number of minutes, or \"never\"",
            });
        }
        Ok(Self::minutes(whole(item, InvalidValue::LockAfter)?)?)
    }

    fn write(&self) -> Option<Value> {
        Some(match self {
            Self::Minutes(LockMinutes(minutes)) => Value::from(i64::from(*minutes)),
            Self::Never => Value::from("never"),
        })
    }
}

/// How long a certificate signed by HashiCorp Vault is asked to live: 1 minute to 24 hours. The role
/// there may give less.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CertificateLife(u16);

impl CertificateLife {
    /// The longest, in minutes: a day.
    pub const MAX_MINUTES: u16 = 24 * 60;

    /// A number of minutes, checked.
    pub fn new(minutes: u16) -> Result<Self, InvalidValue> {
        if (1..=Self::MAX_MINUTES).contains(&minutes) {
            Ok(Self(minutes))
        } else {
            Err(InvalidValue::CertificateLife)
        }
    }

    /// The minutes.
    pub fn minutes(self) -> u16 {
        self.0
    }

    /// The time.
    pub fn duration(self) -> Duration {
        Duration::from_secs(u64::from(self.0) * 60)
    }
}

impl Default for CertificateLife {
    /// 10 minutes (ARCHITECTURE section 4.5).
    fn default() -> Self {
        Self(10)
    }
}

impl Setting for CertificateLife {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        Ok(Self::new(whole(item, InvalidValue::CertificateLife)?)?)
    }

    fn write(&self) -> Option<Value> {
        Some(Value::from(i64::from(self.0)))
    }
}

/// Who vouches for the certificate of HashiCorp Vault's server.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ServerCertificate {
    /// The authorities this system trusts.
    #[default]
    System,
    /// The authority in this file alone.
    File(FullPath),
    /// The file says something that cannot be read. Nothing is connected to then: falling back to the
    /// system's authorities would believe more servers than the user chose.
    NotUnderstood,
}

impl Setting for ServerCertificate {
    fn read(item: &Item) -> Result<Self, ProblemKind> {
        match text(item, "\"system\" or a full path in quotes")? {
            "system" => Ok(Self::System),
            path => Ok(Self::File(FullPath::new(path)?)),
        }
    }

    fn write(&self) -> Option<Value> {
        match self {
            Self::System => Some("system".into()),
            Self::File(path) => path.write(),
            Self::NotUnderstood => None,
        }
    }

    fn unreadable() -> Option<Self> {
        Some(Self::NotUnderstood)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_numbers() {
        for (seconds, good) in [(4, false), (5, true), (120, true), (121, false)] {
            assert_eq!(ConnectTimeout::new(seconds).is_ok(), good);
        }
        for (pixels, good) in [(5, false), (6, true), (72, true), (73, false)] {
            assert_eq!(FontSize::new(pixels).is_ok(), good);
        }
        for (lines, good) in [(0, true), (100_000, true), (100_001, false)] {
            assert_eq!(Scrollback::new(lines).is_ok(), good);
        }
        for (minutes, good) in [(0, false), (1, true), (1440, true), (1441, false)] {
            assert_eq!(LockAfter::minutes(minutes).is_ok(), good);
            assert_eq!(CertificateLife::new(minutes).is_ok(), good);
        }
        assert_eq!(LockAfter::Never.duration(), None);
        assert_eq!(
            LockAfter::default().duration(),
            Some(Duration::from_secs(900))
        );
    }

    #[test]
    fn scheme_names_are_one_plain_line() {
        assert!(SchemeName::new("Solarized Dark").is_ok());
        assert!(SchemeName::new("ü".repeat(64)).is_ok());
        for bad in [
            String::new(),
            "a".repeat(65),
            " lead".into(),
            "trail ".into(),
            "two\nlines".into(),
            "rtl\u{202E}x".into(),
        ] {
            assert_eq!(SchemeName::new(bad), Err(InvalidValue::SchemeName));
        }
        for ours in [SchemeName::light(), SchemeName::dark()] {
            assert_eq!(SchemeName::new(ours.as_str()), Ok(ours));
        }
    }

    #[test]
    fn paths_are_full_and_bounded() {
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        let of_length = |bytes: usize| format!("{root}{}", "a".repeat(bytes - root.len()));
        assert!(FullPath::new(format!("{root}home")).is_ok());
        assert!(FullPath::new(of_length(4096)).is_ok());
        for bad in [
            "Downloads".to_owned(),
            String::new(),
            of_length(4097),
            format!("{root}a\0b"),
        ] {
            assert_eq!(FullPath::new(bad), Err(InvalidValue::Path));
        }
        let shown = format!("{:?}", FullPath::new(format!("{root}home")));
        assert!(!shown.contains("home"), "{shown}");
    }
}
