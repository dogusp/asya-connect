//! Text helpers shared by the readers: decoding a file's bytes (UTF-8 or UTF-16 by its byte
//! order mark), values that borrow from it ([`Piece`]), splitting `host:port`, reading the
//! booleans and numbers other programs write, and making free text fit the model's notes.

use asya_connect_model::{Notes, looks_like_secret, sanitize_line};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::InputFile;
use crate::error::ImportError;
use crate::limits::{MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES};

/// A decoded file's text: borrowed from the caller's bytes when they were UTF-8, otherwise a
/// copy that is wiped when dropped (it may hold the file's passwords).
pub(crate) enum Text<'a> {
    /// The caller's own bytes, which the caller wipes.
    Borrowed(&'a str),
    /// Decoded from UTF-16, wiped on drop.
    Owned(Zeroizing<String>),
}

impl std::ops::Deref for Text<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Self::Borrowed(text) => text,
            Self::Owned(text) => text,
        }
    }
}

/// Decodes a file: UTF-16 (little or big endian) when it starts with that byte order mark,
/// otherwise UTF-8, with or without its mark. Nothing is guessed and nothing is replaced: bytes
/// that are not valid text refuse the file.
pub(crate) fn decode(bytes: &[u8]) -> Result<Text<'_>, ImportError> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16(rest, u16::from_le_bytes).map(Text::Owned);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16(rest, u16::from_be_bytes).map(Text::Owned);
    }
    let rest = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    std::str::from_utf8(rest)
        .map(Text::Borrowed)
        .map_err(|_| ImportError::NotText)
}

/// Decodes UTF-16 into a string allocated once at its largest size (a UTF-16 unit is at most
/// three bytes of UTF-8; a pair of them, four), so no reallocation leaves an unwiped copy.
fn decode_utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> Result<Zeroizing<String>, ImportError> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(ImportError::NotText);
    }
    let mut text = Zeroizing::new(String::with_capacity(pairs.len().saturating_mul(3)));
    for c in char::decode_utf16(pairs.iter().map(|pair| unit(*pair))) {
        text.push(c.map_err(|_| ImportError::NotText)?);
    }
    Ok(text)
}

/// One value of a file: a part of the file's own text wherever it stands there as it is, and
/// otherwise (an escape undone, two parts joined) a copy that is wiped when dropped. Any value
/// may be a password; none is copied without need, and no copy is left behind.
pub(crate) enum Piece<'t> {
    /// A part of the file's text.
    Borrowed(&'t str),
    /// A copy, wiped on drop.
    Owned(Zeroizing<String>),
}

impl Default for Piece<'_> {
    fn default() -> Self {
        Self::Borrowed("")
    }
}

impl std::ops::Deref for Piece<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Self::Borrowed(text) => text,
            Self::Owned(text) => text,
        }
    }
}

impl std::fmt::Debug for Piece<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // It may be a password: only its size is shown.
        write!(f, "Piece({} bytes)", self.len())
    }
}

impl<'t> Piece<'t> {
    /// A copy of `text`, of its exact size.
    pub(crate) fn copy(text: &str) -> Self {
        Self::Owned(Zeroizing::new(text.to_owned()))
    }

    /// What a parser gives for a value of `text`: the part of `text` it borrowed, or the copy
    /// it made.
    pub(crate) fn from_cow(text: &'t str, value: std::borrow::Cow<'_, str>) -> Self {
        match value {
            std::borrow::Cow::Borrowed(part) => {
                within(text, part).map_or_else(|| Self::copy(part), Self::Borrowed)
            }
            std::borrow::Cow::Owned(copy) => Self::Owned(Zeroizing::new(copy)),
        }
    }

    /// Adds `more` at its end. Where the text has to move to a larger buffer, the old one is
    /// wiped.
    pub(crate) fn append(&mut self, more: Piece<'t>) {
        if more.is_empty() {
            return;
        }
        if self.is_empty() {
            *self = more;
            return;
        }
        let needed = self.len().saturating_add(more.len());
        if let Self::Owned(text) = self
            && text.capacity() >= needed
        {
            text.push_str(&more);
            return;
        }
        let mut grown = Zeroizing::new(String::with_capacity(needed.saturating_mul(2)));
        grown.push_str(self);
        grown.push_str(&more);
        *self = Self::Owned(grown);
    }
}

/// `part` as a part of `text`, when that is where it lies in memory. Parsers give parts of their
/// input with a shorter lifetime than the input's own; this finds the same part again, without
/// trusting the address: what it returns is a part of `text` equal to `part`.
pub(crate) fn within<'t>(text: &'t str, part: &str) -> Option<&'t str> {
    let at = part.as_ptr().addr().checked_sub(text.as_ptr().addr())?;
    text.get(at..at.checked_add(part.len())?)
        .filter(|found| *found == part)
}

/// The first `max` bytes of `text`, or fewer so that no character is cut in two.
pub(crate) fn cut(text: &str, max: usize) -> &str {
    text.get(..text.floor_char_boundary(max)).unwrap_or(text)
}

/// Checks the size of one file against [`MAX_FILE_BYTES`] and that it is not empty.
pub(crate) fn check_size(bytes: &[u8]) -> Result<(), ImportError> {
    if bytes.is_empty() {
        return Err(ImportError::Empty);
    }
    if bytes.len() > MAX_FILE_BYTES {
        return Err(ImportError::TooLarge);
    }
    Ok(())
}

/// Checks a set of files against [`MAX_FILES`] and [`MAX_TOTAL_BYTES`].
pub(crate) fn check_files(files: &[InputFile<'_>]) -> Result<(), ImportError> {
    if files.is_empty() {
        return Err(ImportError::Empty);
    }
    let total = files
        .iter()
        .map(|f| f.bytes.len())
        .fold(0usize, usize::saturating_add);
    if files.len() > MAX_FILES || total > MAX_TOTAL_BYTES {
        return Err(ImportError::TooManyFiles);
    }
    Ok(())
}

/// A host and an optional port as other programs write them together: `host`, `host:port`,
/// `[2001:db8::1]:port`, `[2001:db8::1]`, or a bare IPv6 address (more than one colon, no
/// brackets: all of it is the host). Brackets followed by anything but a port are no address:
/// all of it is then given as the host, which no host can be, so that `[2001:db8::1]3390` is
/// refused and not read with the default port.
pub(crate) fn split_host_port(text: &str) -> (&str, Option<&str>) {
    let text = text.trim();
    if let Some(inner) = text.strip_prefix('[')
        && let Some((host, after)) = inner.split_once(']')
    {
        return match after.strip_prefix(':') {
            Some(port) => (host, Some(port)),
            None if after.trim().is_empty() => (host, None),
            None => (text, None),
        };
    }
    match text.split_once(':') {
        Some((host, port)) if !port.contains(':') => (host, Some(port)),
        _ => (text, None),
    }
}

/// A boolean as .NET's `bool.TryParse` reads it (`True`, `false`, in any case, with spaces
/// around), which mRemoteNG and Remote Desktop Manager write.
pub(crate) fn dotnet_bool(text: &str) -> Option<bool> {
    let text = text.trim();
    if text.eq_ignore_ascii_case("true") {
        Some(true)
    } else if text.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

/// A whole number, with spaces around allowed and an optional sign.
pub(crate) fn int(text: &str) -> Option<i64> {
    text.trim().parse().ok()
}

/// A switch of a Remmina profile, as `remmina_file_get_int` reads it: a word with a small `t` at
/// its start is on, as is any number but 0. `None` for anything else, which Remmina takes as off.
pub(crate) fn flag(text: &str) -> Option<bool> {
    if text.starts_with('t') {
        return Some(true);
    }
    int(text).map(|n| n != 0)
}

/// Whether a switch sends the connection another way than directly: on, unless it is empty or says
/// `0` or `false`. What a program makes of any other word is no reason to go around the way the
/// user set.
pub(crate) fn uses_way(text: &str) -> bool {
    let text = text.trim();
    !text.is_empty() && !text.eq_ignore_ascii_case("false") && int(text) != Some(0)
}

/// Free text made into a connection's or folder's notes once, for every item that uses it.
#[derive(Debug, Clone, Default)]
pub(crate) struct CleanNotes {
    /// What is kept of it.
    pub(crate) notes: Option<Notes>,
    /// Whether anything was replaced or cut.
    pub(crate) changed: bool,
    /// Whether what is kept looks as if it holds a secret.
    pub(crate) may_hold_secret: bool,
}

impl CleanNotes {
    /// From free text.
    pub(crate) fn new(text: &str) -> Self {
        let (notes, changed) = notes(text);
        let may_hold_secret = notes
            .as_ref()
            .is_some_and(|n| looks_like_secret(n.as_str()));
        Self {
            notes,
            changed,
            may_hold_secret,
        }
    }
}

/// Free text made into notes: line ends made `\n`, each character a note refuses (control,
/// direction-changing and invisible characters, but not tabs and new lines) replaced with
/// U+FFFD, NFC, trimmed, cut at the notes' length. `None` when nothing is left; the flag says
/// whether anything was replaced or cut.
fn notes(text: &str) -> (Option<Notes>, bool) {
    let unified = text.replace("\r\n", "\n").replace('\r', "\n");
    let cleaned: String = unified
        .split('\n')
        .map(|line| {
            line.split('\t')
                .map(sanitize_line)
                .collect::<Vec<_>>()
                .join("\t")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut changed = cleaned != unified;
    let normalised: String = cleaned.nfc().collect();
    let trimmed = normalised.trim();
    let cut: String = trimmed.chars().take(Notes::MAX_CHARS).collect();
    if cut.len() != trimmed.len() {
        changed = true;
    }
    if cut.trim().is_empty() {
        return (None, changed);
    }
    match Notes::new(cut.trim_end()) {
        Ok(notes) => (Some(notes), changed),
        // Every character a note refuses was replaced above; what is left cannot be refused.
        // Should the model's rule ever grow stricter than `sanitize_line`, the notes are
        // dropped rather than the connection.
        Err(_) => (None, true),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn files_are_decoded_by_their_byte_order_mark() {
        assert_eq!(&*decode(b"abc").unwrap(), "abc");
        assert_eq!(&*decode(b"\xEF\xBB\xBFabc").unwrap(), "abc");
        assert_eq!(&*decode(b"\xFF\xFEa\0b\0").unwrap(), "ab");
        assert_eq!(&*decode(b"\xFE\xFF\0a\0b").unwrap(), "ab");
        assert!(matches!(decode(b"\xFF\xFEa\0b"), Err(ImportError::NotText)));
        // Four-byte characters from surrogate pairs, at the largest size allocated.
        let wide: Vec<u8> = "\u{1F600}\u{10FFFF}a"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let bytes = [&[0xFF, 0xFE][..], &wide].concat();
        let text = decode(&bytes).unwrap();
        assert_eq!(&*text, "\u{1F600}\u{10FFFF}a");
        assert!(matches!(text, Text::Owned(_)));
        // A lone surrogate is not text.
        assert!(matches!(
            decode(b"\xFF\xFE\x00\xD8"),
            Err(ImportError::NotText)
        ));
        assert!(matches!(decode(b"\xC3\x28"), Err(ImportError::NotText)));
    }

    #[test]
    fn hosts_and_ports_are_split_as_written() {
        assert_eq!(
            split_host_port("web.example.com"),
            ("web.example.com", None)
        );
        assert_eq!(
            split_host_port(" web.example.com:2222 "),
            ("web.example.com", Some("2222"))
        );
        assert_eq!(
            split_host_port("[2001:db8::1]:3390"),
            ("2001:db8::1", Some("3390"))
        );
        assert_eq!(split_host_port("[2001:db8::1]"), ("2001:db8::1", None));
        assert_eq!(split_host_port("2001:db8::1"), ("2001:db8::1", None));
        assert_eq!(split_host_port("192.0.2.1:"), ("192.0.2.1", Some("")));
        for junk in [
            "[2001:db8::1]3390",
            "[2001:db8::1]x:3390",
            "[192.0.2.1]@192.0.2.2",
        ] {
            let (host, port) = split_host_port(junk);
            assert_eq!((host, port), (junk, None));
            assert!(asya_connect_model::Host::parse(host).is_err(), "{junk}");
        }
    }

    #[test]
    fn a_piece_borrows_where_it_can() {
        let text = String::from("one two");
        let part = &text.as_str()[4..];
        assert!(matches!(
            Piece::from_cow(&text, std::borrow::Cow::Borrowed(part)),
            Piece::Borrowed("two")
        ));
        // Equal text from elsewhere is copied, never taken for the file's.
        let other = String::from("two");
        assert!(matches!(
            Piece::from_cow(&text, std::borrow::Cow::Borrowed(&other)),
            Piece::Owned(_)
        ));
        let mut piece = Piece::default();
        piece.append(Piece::Borrowed("one"));
        assert!(matches!(piece, Piece::Borrowed("one")));
        for _ in 0..100 {
            piece.append(Piece::Borrowed("&"));
        }
        assert_eq!(&*piece, format!("one{}", "&".repeat(100)));
        assert!(!format!("{:?}", Piece::copy("hunter2")).contains("hunter2"));
    }

    #[test]
    fn text_is_cut_between_characters() {
        assert_eq!(cut("a\u{e9}b", 2), "a");
        assert_eq!(cut("a\u{e9}b", 3), "a\u{e9}");
        assert_eq!(cut("abc", 10), "abc");
    }

    #[test]
    fn notes_that_look_like_a_secret_are_marked() {
        assert!(CleanNotes::new("login: password=hunter2").may_hold_secret);
        assert!(!CleanNotes::new("the way in").may_hold_secret);
    }

    #[test]
    fn dotnet_booleans_ignore_case() {
        assert_eq!(dotnet_bool("True"), Some(true));
        assert_eq!(dotnet_bool(" FALSE "), Some(false));
        assert_eq!(dotnet_bool("1"), None);
        assert_eq!(flag("0"), Some(false));
        assert_eq!(flag(" 2"), Some(true));
        assert_eq!(flag("x"), None);
        assert_eq!(flag("true"), Some(true));
        assert_eq!(flag("false"), None);
        for off in ["", " ", "0", " 00", "false", "FALSE "] {
            assert!(!uses_way(off), "{off:?}");
        }
        for on in [
            "1",
            "true",
            "TRUE",
            "yes",
            "on",
            "-1",
            "x",
            "99999999999999999999",
        ] {
            assert!(uses_way(on), "{on:?}");
        }
    }

    #[test]
    fn notes_keep_lines_and_tabs_and_replace_the_rest() {
        let (kept, changed) = notes("first\r\nsecond\tcolumn");
        assert_eq!(kept.unwrap().as_str(), "first\nsecond\tcolumn");
        assert!(!changed);
        let (kept, changed) = notes("a\u{202E}b\u{1b}[31m");
        assert_eq!(kept.unwrap().as_str(), "a\u{FFFD}b\u{FFFD}[31m");
        assert!(changed);
        let (kept, changed) = notes(&"x".repeat(Notes::MAX_CHARS + 5));
        assert_eq!(kept.unwrap().as_str().chars().count(), Notes::MAX_CHARS);
        assert!(changed);
        assert_eq!(notes("  \n ").0, None);
    }

    proptest! {
        #[test]
        fn notes_always_fit(text in "\\PC{0,64}|[\\x00-\\x1f\u{202a}-\u{202e}\u{200b} a]{0,64}") {
            let (kept, _) = notes(&text);
            if let Some(kept) = kept {
                prop_assert!(Notes::new(kept.as_str()).is_ok());
            }
        }

        #[test]
        fn decoding_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = decode(&bytes);
        }
    }
}
