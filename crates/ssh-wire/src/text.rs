//! A server's text, made plain on both sides.

use std::fmt;
use std::ops::Deref;

use asya_connect_ipc::BoundedString;
use asya_connect_terminal_wire::text;
use serde::de::{Deserialize, Deserializer};
use serde::ser::{Serialize, Serializer};

/// Text that a server wrote, at most `MAX` bytes and plain: control characters are pictures of
/// themselves, a line break among them, characters that draw nothing are U+FFFD, and characters that
/// turn the direction of the text around are gone ([`text::plain`]).
///
/// There is no other way to one than through that function, decoding included: a worker that was
/// taken over can send anything, and what comes out here is plain all the same. Its `Debug` says how
/// long it is and not what it says: a server's words are content of the session.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct Plain<const MAX: usize>(BoundedString<MAX>);

impl<const MAX: usize> Plain<MAX> {
    /// The maximum length in bytes.
    pub const MAX: usize = MAX;

    /// `server_text` made plain, cut to `MAX` bytes at a character boundary.
    pub fn new(server_text: &str) -> Self {
        // Already cut to MAX, so nothing is taken off here.
        Self(BoundedString::truncating(&text::plain(server_text, MAX)))
    }

    /// The text, to be shown as plain text and never as markup.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The text, unwrapped.
    pub fn into_inner(self) -> String {
        self.0.into_inner()
    }
}

impl<const MAX: usize> Deref for Plain<MAX> {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl<const MAX: usize> fmt::Debug for Plain<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[text of {} bytes]", self.0.len())
    }
}

impl<const MAX: usize> Serialize for Plain<MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, const MAX: usize> Deserialize<'de> for Plain<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // The bound is checked before the copy.
        let said = BoundedString::<MAX>::deserialize(deserializer)?;
        Ok(Self::new(&said))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn decoded(text: &str) -> Option<Plain<16>> {
        postcard::from_bytes(&postcard::to_allocvec(text).unwrap()).ok()
    }

    #[test]
    fn a_servers_text_is_plain_however_it_came() {
        // An escape sequence, a line break and a character that turns the direction around.
        let hostile = "\u{1b}[2J\n\u{202e}ok";
        let plain = "\u{241b}[2J\u{240a}ok";
        assert_eq!(Plain::<16>::new(hostile).as_str(), plain);
        assert_eq!(decoded(hostile).unwrap().as_str(), plain);
        // And one that would not be seen.
        assert_eq!(
            Plain::<16>::new("pass\u{200b}word").as_str(),
            "pass\u{fffd}word"
        );
        assert_eq!(
            decoded("pass\u{200b}word").unwrap().as_str(),
            "pass\u{fffd}word"
        );
    }

    #[test]
    fn text_is_bounded() {
        assert_eq!(Plain::<3>::new("abcd").as_str(), "abc");
        // Each picture takes three bytes.
        assert_eq!(Plain::<4>::new("\n\n").as_str(), "\u{240a}");
        assert_eq!(decoded(&"x".repeat(16)).unwrap().len(), 16);
        assert!(decoded(&"x".repeat(17)).is_none());
        // Within the bound as it came, and over it once it is plain: cut.
        assert_eq!(decoded(&"\n".repeat(16)).unwrap().len(), 15);
    }

    #[test]
    fn debug_shows_no_text() {
        assert_eq!(
            format!("{:?}", Plain::<16>::new("welcome")),
            "[text of 7 bytes]"
        );
    }

    proptest! {
        #[test]
        fn what_is_plain_stays_as_it_is(
            characters in proptest::collection::vec(any::<char>(), 0..100),
        ) {
            let once = Plain::<64>::new(&String::from_iter(characters));
            prop_assert!(once.len() <= 64);
            prop_assert!(!once.chars().any(|c| c.is_control() || text::is_bidi_control(c)));
            prop_assert!(!once.chars().any(text::is_invisible));
            prop_assert_eq!(&Plain::<64>::new(&once), &once);
            let bytes = postcard::to_allocvec(&once).unwrap();
            prop_assert_eq!(postcard::from_bytes::<Plain<64>>(&bytes).unwrap(), once);
        }
    }
}
