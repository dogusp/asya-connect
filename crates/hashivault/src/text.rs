//! Text a server wrote, made safe to show: bounded, with control and direction-changing characters
//! and those that draw nothing made visible (the `untrusted-remote` skill: server text is shown plain).
//!
//! Which characters those are is said in one place, `asya-connect-model`.

use std::fmt;

use asya_connect_model::{is_plain_line, sanitize_line};

/// The most messages kept from one error response.
pub const MAX_SERVER_MESSAGES: usize = 4;
/// The most characters kept from one message; longer ones end in `…`.
pub const MAX_SERVER_MESSAGE_CHARS: usize = 256;

/// Messages from Vault's `errors` list or warnings, kept for Show log.
///
/// At most [`MAX_SERVER_MESSAGES`] messages of at most [`MAX_SERVER_MESSAGE_CHARS`] characters
/// each; control characters (C0, C1, DEL), line and paragraph separators, the bidirectional
/// formatting characters and what draws nothing are written as `\u{…}` escapes, so a message can
/// neither move the cursor of a terminal, nor reorder what is shown around it, nor pretend to be
/// several lines or another text.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ServerText {
    messages: Vec<String>,
    omitted: usize,
}

impl ServerText {
    /// Keeps the first messages of `messages`, bounded and escaped.
    pub(crate) fn from_messages<'a>(messages: impl IntoIterator<Item = &'a str>) -> Self {
        let mut text = Self::default();
        for message in messages {
            if text.messages.len() < MAX_SERVER_MESSAGES {
                text.messages.push(escape_bounded(message));
            } else {
                text.omitted = text.omitted.saturating_add(1);
            }
        }
        text
    }

    /// One message of the library's own: a value the server sent that is shown, such as the
    /// host a redirect named.
    pub(crate) fn single(message: &str) -> Self {
        Self::from_messages([message])
    }

    /// The messages, already escaped.
    #[must_use]
    pub fn messages(&self) -> &[String] {
        &self.messages
    }

    /// How many more messages the server sent than were kept.
    #[must_use]
    pub fn omitted(&self) -> usize {
        self.omitted
    }

    /// Whether the server said nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}

impl fmt::Display for ServerText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, message) in self.messages.iter().enumerate() {
            if index > 0 {
                f.write_str("; ")?;
            }
            f.write_str(message)?;
        }
        if self.omitted > 0 {
            write!(f, " (and {} more)", self.omitted)?;
        }
        Ok(())
    }
}

impl fmt::Debug for ServerText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServerText({self})")
    }
}

/// Whether `text` can be shown as it is, and is no other text than it looks like: the rule for the names
/// of the model, which also refuses what draws nothing, and joiners and variation selectors where no
/// script and no emoji needs them.
pub(crate) fn is_plain(text: &str) -> bool {
    is_plain_line(text)
}

fn escape_bounded(message: &str) -> String {
    let Some((end, _)) = message.char_indices().nth(MAX_SERVER_MESSAGE_CHARS) else {
        return escape(message);
    };
    // Cut first: a character whose neighbour is cut off may hide then.
    let mut out = escape(&message[..end]);
    out.push('…');
    out
}

/// `text` with every character that [`is_plain`] refuses written as a `\u{…}` escape, whole: for names
/// and values a server sent that the caller already bounded (field names, custom metadata, a
/// certificate's key id and options), which are shown but also compared. So nothing is left out or
/// replaced by one and the same sign: what differs still differs.
pub(crate) fn escape(text: &str) -> String {
    let mut shown = text.to_owned();
    // A joiner may have been allowed for a neighbour that is written out now, so look again. Each time
    // at least one character becomes ASCII.
    while !is_plain(&shown) {
        let marked = sanitize_line(&shown);
        let mut out = String::with_capacity(shown.len() + 8);
        // Character by character: one that is refused became another one.
        for (c, kept) in shown.chars().zip(marked.chars()) {
            if c == kept {
                out.push(c);
            } else {
                out.extend(c.escape_unicode());
            }
        }
        shown = out;
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn controls_and_direction_marks_are_visible() {
        let text = ServerText::single("a\x1b[31mred\r\nb\u{202e}c\u{2066}\u{9b}");
        assert_eq!(
            text.messages()[0],
            "a\\u{1b}[31mred\\u{d}\\u{a}b\\u{202e}c\\u{2066}\\u{9b}"
        );
    }

    #[test]
    fn messages_are_bounded() {
        let long = "x".repeat(10_000);
        let many: Vec<&str> = std::iter::repeat_n(long.as_str(), 10).collect();
        let text = ServerText::from_messages(many);
        assert_eq!(text.messages().len(), MAX_SERVER_MESSAGES);
        assert_eq!(
            text.messages()[0].chars().count(),
            MAX_SERVER_MESSAGE_CHARS + 1
        );
        assert!(text.to_string().ends_with("(and 6 more)"));
        assert_eq!(text.omitted(), 6);
    }

    #[test]
    fn names_are_escaped_whole() {
        assert_eq!(escape("password"), "password");
        let long = format!("{}\u{202e}", "x".repeat(1000));
        assert_eq!(escape(&long), format!("{}\\u{{202e}}", "x".repeat(1000)));
    }

    #[test]
    fn what_draws_nothing_is_visible() {
        for hidden in [
            '\u{200B}',  // zero width space
            '\u{AD}',    // soft hyphen
            '\u{2060}',  // word joiner
            '\u{FEFF}',  // byte order mark
            '\u{3164}',  // Hangul filler
            '\u{2028}',  // line separator
            '\u{E0041}', // tag
            '\u{200C}',  // a non-joiner after a Latin letter
            '\u{200D}',  // a joiner
            '\u{FE0F}',  // and the selectors
            '\u{E0100}',
        ] {
            let code = u32::from(hidden);
            assert_eq!(
                escape(&format!("password{hidden}")),
                format!("password\\u{{{code:x}}}")
            );
            // Not behind another letter than ASCII either.
            assert_eq!(escape(&format!("ü{hidden}")), format!("ü\\u{{{code:x}}}"));
            assert_eq!(
                ServerText::single(&format!("a{hidden}b")).messages()[0],
                format!("a\\u{{{code:x}}}b")
            );
        }
    }

    #[test]
    fn what_writing_and_emoji_need_stays() {
        for text in [
            "İstanbul 漢字 👩\u{200D}👧",
            "\u{2764}\u{FE0F}\u{200D}\u{1F525} 1\u{FE0F}\u{20E3}",
            // Persian with a non-joiner, Devanagari with a joiner.
            "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}",
            "\u{915}\u{94D}\u{200D}\u{937}",
            // An ideographic variation sequence.
            "\u{845B}\u{E0100}",
        ] {
            assert_eq!(escape(text), text);
        }
    }

    /// A non-joiner between two letters that join, past a mark that hides: once that is written out,
    /// the non-joiner has no letter beside it any more.
    #[test]
    fn what_was_allowed_for_a_neighbour_is_looked_at_again() {
        assert_eq!(
            escape("\u{628}\u{200B}\u{200C}\u{628}"),
            "\u{628}\\u{200b}\\u{200c}\u{628}"
        );
        // The keycap is cut off, and the selector hides without it.
        let long = format!(
            "{}1\u{FE0F}\u{20E3}",
            "x".repeat(MAX_SERVER_MESSAGE_CHARS - 2)
        );
        assert!(ServerText::single(&long).messages()[0].ends_with("x1\\u{fe0f}…"));
    }

    proptest! {
        #[test]
        fn escaped_names_hold_nothing_dangerous(name in any::<String>()) {
            let shown = escape(&name);
            prop_assert!(is_plain(&shown));
            prop_assert_eq!(escape(&shown), shown.as_str());
        }

        #[test]
        fn names_that_differ_still_differ(
            names in proptest::collection::vec(
                proptest::collection::vec(prop::sample::select(vec![
                    'a', '1', 'ü', '\u{AD}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{202E}', '\u{20E3}',
                    '\u{2764}', '\u{FE0E}', '\u{FE0F}', '\u{E0100}', '\u{E0041}', '\u{FFFD}', '👩',
                    '\u{94D}', '\u{628}', '\u{64E}', '漢',
                ]), 0..8),
                2,
            ),
        ) {
            let [one, other] = [&names[0], &names[1]].map(String::from_iter);
            prop_assert!(is_plain(&escape(&one)));
            // There is no backslash in these, so an escape is never the text itself.
            prop_assert_eq!(one == other, escape(&one) == escape(&other));
        }

        #[test]
        fn nothing_dangerous_survives(message in any::<String>()) {
            let text = ServerText::single(&message);
            let shown = text.to_string();
            prop_assert!(is_plain(&shown));
            prop_assert!(shown.chars().count() <= MAX_SERVER_MESSAGE_CHARS * 12 + 1);
        }
    }
}
