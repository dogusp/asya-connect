//! Text that comes from another program: checked or escaped before it goes anywhere.

use asya_connect_model::{is_plain_line, sanitize_line};

/// Whether `text` is one to `max` bytes of printable ASCII without spaces (0x21 to 0x7E).
///
/// Links (RFC 3986 URIs are ASCII; anything else is percent-encoded) and activation tokens
/// (the compositors' tokens are ASCII) must pass this. It keeps out control characters, bidi
/// overrides, zero-width characters, line and paragraph separators and look-alike letters in one
/// rule.
pub(crate) fn is_printable_ascii(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// `text` with every character that hides something written as `\u{…}`, cut to at most `max` bytes (plus
/// the ellipsis that marks the cut).
///
/// Which those are is said in one place, [`is_plain_line`] of `asya-connect-model`: controls, line and
/// paragraph separators, direction controls, everything that draws nothing, and joiners and variation
/// selectors where no script and no emoji needs them.
pub(crate) fn escape(text: &str, max: usize) -> String {
    // No character becomes shorter than one byte, so what is behind these is cut off in any case.
    let end = text.char_indices().nth(max.saturating_add(1));
    let mut shown = escape_all(end.map_or(text, |(end, _)| &text[..end]));
    if shown.len() <= max {
        return shown;
    }
    let mut cut = shown.floor_char_boundary(max);
    // An escape is never cut in half.
    if let Some(start) = shown[..cut].rfind('\\')
        && shown[start..].starts_with("\\u{")
        && shown[start..]
            .find('}')
            .is_some_and(|length| start + length >= cut)
    {
        cut = start;
    }
    shown.truncate(cut);
    // A joiner or a selector may have lost the neighbour it was there for.
    while !is_plain_line(&shown) {
        shown.pop();
    }
    shown.push('…');
    shown
}

fn escape_all(text: &str) -> String {
    let mut shown = text.to_owned();
    // A joiner may have been allowed for a neighbour that is written out now, so look again. Each time at
    // least one character becomes ASCII.
    while !is_plain_line(&shown) {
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
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn printable_ascii_refuses_every_other_class() {
        assert!(is_printable_ascii("ssh://user@example.org:22/", 100));
        assert!(is_printable_ascii("~!#$%&'()*+,-./:;<=>?@[\\]^_`{|}", 100));
        for bad in [
            "",
            "a b",         // space
            "a\tb",        // tab
            "a\u{1b}[31m", // ESC
            "a\u{7f}",     // DEL
            "a\u{85}",     // NEL, C1 control
            "a\u{a0}b",    // no-break space
            "a\u{202a}b",  // LRE
            "a\u{202e}b",  // RLO
            "a\u{2066}b",  // LRI
            "a\u{2069}b",  // PDI
            "a\u{200b}b",  // zero-width space
            "a\u{200d}b",  // zero-width joiner
            "a\u{200f}b",  // RLM
            "a\u{2028}b",  // line separator
            "a\u{2029}b",  // paragraph separator
            "a\u{feff}b",  // BOM
            "\u{430}pple", // Cyrillic a
            "a\u{e0041}",  // tag character
        ] {
            assert!(!is_printable_ascii(bad, 100), "{bad:?}");
        }
        assert!(is_printable_ascii(&"x".repeat(10), 10));
        assert!(!is_printable_ascii(&"x".repeat(11), 10));
    }

    #[test]
    fn escape_writes_controls_format_and_separators_as_code_points() {
        assert_eq!(escape("plain text ü", 100), "plain text ü");
        assert_eq!(escape("a\u{1b}[31mb", 100), "a\\u{1b}[31mb");
        assert_eq!(escape("a\nb\u{7f}", 100), "a\\u{a}b\\u{7f}");
        assert_eq!(escape("\u{202e}evil", 100), "\\u{202e}evil");
        assert_eq!(escape("x\u{2066}\u{2069}", 100), "x\\u{2066}\\u{2069}");
        assert_eq!(escape("\u{200b}\u{feff}", 100), "\\u{200b}\\u{feff}");
        assert_eq!(escape("\u{2028}\u{2029}", 100), "\\u{2028}\\u{2029}");
        assert_eq!(escape("\u{ad}\u{e0041}", 100), "\\u{ad}\\u{e0041}");
    }

    #[test]
    fn escape_writes_what_draws_nothing() {
        for hidden in [
            '\u{200B}',  // zero width space
            '\u{AD}',    // soft hyphen
            '\u{2060}',  // word joiner
            '\u{FEFF}',  // byte order mark
            '\u{3164}',  // Hangul filler
            '\u{2028}',  // line separator
            '\u{E0041}', // tag
            '\u{200D}',  // a joiner after a Latin letter
            '\u{FE0F}',  // and a selector there
            '\u{E0100}',
        ] {
            let code = u32::from(hidden);
            assert_eq!(
                escape(&format!("report{hidden}.pdf"), 100),
                format!("report\\u{{{code:x}}}.pdf")
            );
        }
        // What scripts and emoji need stays.
        for text in [
            "👩\u{200D}👧 1\u{FE0F}\u{20E3}",
            "\u{645}\u{6CC}\u{200C}\u{62E}",
            "\u{915}\u{94D}\u{200D}\u{937}",
        ] {
            assert_eq!(escape(text, 100), text);
        }
        // Without the letter that it was allowed for, a non-joiner hides too.
        assert_eq!(
            escape("\u{628}\u{200B}\u{200C}\u{628}", 100),
            "\u{628}\\u{200b}\\u{200c}\u{628}"
        );
    }

    #[test]
    fn escape_cuts_at_the_limit_on_a_character_boundary() {
        let long = "ü".repeat(1000);
        let cut = escape(&long, 11);
        assert!(cut.len() <= 11 + '…'.len_utf8());
        assert!(cut.ends_with('…'));
        assert_eq!(escape("abc", 3), "abc");
        // An escape is never cut in half.
        assert_eq!(escape("ab\u{1b}", 5), "ab…");
        assert_eq!(escape("ab\u{1b}c", 8), "ab\\u{1b}…");
        // A backslash of the text itself is none.
        assert_eq!(escape("a\\bcd", 3), "a\\b…");
        // The selector goes with the keycap it was there for.
        assert_eq!(escape("1\u{FE0F}\u{20E3}", 7), "1\u{FE0F}\u{20E3}");
        assert_eq!(escape("1\u{FE0F}\u{20E3}", 6), "1…");
        assert_eq!(escape("abc", 0), "…");
        assert_eq!(escape("", 0), "");
    }

    proptest! {
        #[test]
        fn what_is_escaped_hides_nothing_and_is_bounded(
            characters in proptest::collection::vec(
                prop_oneof![
                    any::<char>(),
                    prop::sample::select(vec![
                        'a', '1', '\\', '\n', '\u{AD}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{202E}',
                        '\u{20E3}', '\u{FE0F}', '\u{E0100}', '\u{E0041}', '👩', '\u{94D}', '\u{628}',
                    ]),
                ],
                0..24,
            ),
            max in 0usize..64,
        ) {
            let text = String::from_iter(characters);
            let shown = escape(&text, max);
            prop_assert!(shown.len() <= max + '…'.len_utf8());
            prop_assert!(is_plain_line(&shown));
            let whole = escape(&text, usize::MAX);
            prop_assert!(shown == whole || whole.starts_with(shown.trim_end_matches('…')));
        }
    }
}
