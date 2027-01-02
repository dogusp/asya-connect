//! Text a server wrote, made safe to show as plain text (DESIGN principle 7, the
//! `untrusted-remote` skill): control characters and characters that draw nothing made visible,
//! bidirectional controls removed, length bounded.

/// Whether `c` is a bidirectional formatting control (embeddings, overrides, isolates and the
/// directional marks). These reorder the text around them, so a server could make a title or a
/// cell read differently from what it contains.
pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Unicode's Default_Ignorable_Code_Point (DerivedCoreProperties.txt, Unicode 18.0.0, 4,174 code
/// points) without what scripts, emoji and the direction check need: the zero-width joiner and
/// non-joiner (U+200D, U+200C), the characters of property Variation_Selector (PropList.txt), and
/// the direction controls, which [`is_bidi_control`] answers for. Sorted ranges, both ends
/// included. The property covers reserved code points too, so that it holds for characters
/// assigned later. Added to it: the line and paragraph separators and the interlinear annotation
/// characters (U+2028, U+2029, U+FFF9 to U+FFFB), which terminals draw as nothing too.
const INVISIBLE: [(char, char); 17] = [
    ('\u{00AD}', '\u{00AD}'),   // soft hyphen
    ('\u{034F}', '\u{034F}'),   // combining grapheme joiner
    ('\u{115F}', '\u{1160}'),   // Hangul choseong and jungseong fillers
    ('\u{17B4}', '\u{17B5}'),   // Khmer inherent vowels
    ('\u{180E}', '\u{180E}'),   // Mongolian vowel separator
    ('\u{200B}', '\u{200B}'),   // zero width space
    ('\u{2028}', '\u{2029}'),   // line and paragraph separator
    ('\u{2060}', '\u{2065}'),   // word joiner, invisible operators
    ('\u{206A}', '\u{206F}'),   // deprecated format characters
    ('\u{3164}', '\u{3164}'),   // Hangul filler
    ('\u{FEFF}', '\u{FEFF}'),   // zero width no-break space, byte order mark
    ('\u{FFA0}', '\u{FFA0}'),   // halfwidth Hangul filler
    ('\u{FFF0}', '\u{FFFB}'),   // reserved, interlinear annotation
    ('\u{1BCA0}', '\u{1BCA3}'), // shorthand format controls
    ('\u{1D173}', '\u{1D17A}'), // musical format controls
    ('\u{E0000}', '\u{E00FF}'), // tags
    ('\u{E01F0}', '\u{E0FFF}'), // reserved
];

/// Whether `c` draws nothing, so text holding it is not what it looks like: a character of
/// Unicode's Default_Ignorable_Code_Point, a line or paragraph separator or an annotation
/// character. Not the zero-width joiner and non-joiner and the variation selectors, which scripts
/// and emoji need ([`hides_where_it_stands`] judges them by their place), nor the direction
/// controls, which [`is_bidi_control`] tells apart.
pub fn is_invisible(c: char) -> bool {
    INVISIBLE
        .iter()
        .any(|&(first, last)| (first..=last).contains(&c))
}

/// The zero-width non-joiner and joiner.
fn is_joiner(c: char) -> bool {
    matches!(c, '\u{200C}' | '\u{200D}')
}

/// A character of Unicode's property Variation_Selector (PropList.txt, Unicode 18.0.0).
fn is_variation_selector(c: char) -> bool {
    matches!(
        c,
        '\u{180B}'..='\u{180D}' | '\u{180F}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Whether `c` is a joiner or a variation selector in a place where no script and no emoji needs
/// it, so that it only hides: at the start, after an ASCII character (`rm` and a joiner looks like
/// `rm`), or after another one of its kind (a run of selectors can carry any data unseen).
/// `previous` and `next` are its neighbours in the text. A selector between a digit, `#` or `*`
/// and U+20E3 makes a keycap emoji and is fine; so is a joiner after a selector (❤️‍🔥).
pub fn hides_where_it_stands(previous: Option<char>, c: char, next: Option<char>) -> bool {
    let joiner = is_joiner(c);
    if !joiner && !is_variation_selector(c) {
        return false;
    }
    match previous {
        None => true,
        Some('0'..='9' | '#' | '*') if c == '\u{FE0F}' => next != Some('\u{20E3}'),
        Some(p) => p.is_ascii() || is_joiner(p) || (!joiner && is_variation_selector(p)),
    }
}

/// `c` as something visible if it is a control character: C0 controls and DEL become their
/// Unicode control pictures (`␛`, `␤`…), C1 controls the replacement character, and so does a
/// character that draws nothing ([`is_invisible`]). Bidirectional controls become nothing.
/// Anything else is returned as it is, a joiner or a variation selector too: whether one hides
/// depends on its neighbours, which [`plain`] looks at.
pub fn visible(c: char) -> Option<char> {
    match c {
        '\u{0}'..='\u{1f}' => char::from_u32(0x2400 + c as u32),
        '\u{7f}' => Some('\u{2421}'),
        '\u{80}'..='\u{9f}' => Some('\u{FFFD}'),
        c if is_bidi_control(c) => None,
        c if is_invisible(c) => Some(HIDDEN),
        c => Some(c),
    }
}

/// What stands for a character that could not be seen.
const HIDDEN: char = '\u{FFFD}';

/// Whether [`visible`] can have put `c` in the place of another character. No script continues
/// after one.
fn is_stand_in(c: char) -> bool {
    matches!(c, HIDDEN | '\u{2400}'..='\u{241F}' | '\u{2421}')
}

/// `text` with every character made visible that cannot be seen: controls and characters that draw
/// nothing ([`visible`]), and joiners and variation selectors where no script and no emoji needs
/// them ([`hides_where_it_stands`]). Cut at a character boundary to at most `max_bytes` bytes.
///
/// What is plain stays as it is when it is made plain again with the same bound: both sides of a
/// worker do that.
pub fn plain(text: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_bytes));
    // The neighbours are those in what is shown, so that a second pass judges alike.
    let mut previous = None;
    let mut rest = text.chars().filter_map(visible).peekable();
    while let Some(c) = rest.next() {
        // One that will be cut off is no neighbour.
        let next = rest
            .peek()
            .copied()
            .filter(|next| out.len() + c.len_utf8() + next.len_utf8() <= max_bytes);
        let joins = is_joiner(c) || is_variation_selector(c);
        let hides = hides_where_it_stands(previous, c, next)
            || (joins && previous.is_some_and(is_stand_in));
        let c = if hides { HIDDEN } else { c };
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
        previous = Some(c);
    }
    out
}

/// `text` cut to at most `max_bytes` bytes at a character boundary, without other changes.
pub fn truncate(text: &mut String, max_bytes: usize) {
    if text.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        // Index 0 is always a boundary, so this stops.
        end -= 1;
    }
    text.truncate(end);
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn controls_become_pictures() {
        assert_eq!(plain("a\x1b[31mb\r\n\x07\x7f", 100), "a␛[31mb␍␊␇␡");
        assert_eq!(plain("x\u{9b}y", 100), "x\u{FFFD}y");
    }

    #[test]
    fn bidi_controls_are_removed() {
        assert_eq!(plain("abc\u{202E}fed\u{2066}x\u{200F}", 100), "abcfedx");
    }

    #[test]
    fn plain_text_is_unchanged() {
        for text in [
            "İstanbul: vim ~/notes 漢字 👩‍👧",
            // A selector, a joiner after it, and a keycap.
            "\u{2764}\u{FE0F}\u{200D}\u{1F525} 1\u{FE0F}\u{20E3}",
            // Persian with a non-joiner, Devanagari with a joiner.
            "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}",
            "\u{915}\u{94D}\u{200D}\u{937}",
            // An ideographic variation sequence.
            "\u{845B}\u{E0100}",
        ] {
            assert_eq!(plain(text, 100), text);
        }
    }

    #[test]
    fn what_draws_nothing_is_shown() {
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
        ] {
            let text = format!("report{hidden}.pdf");
            assert_eq!(plain(&text, 100), "report\u{FFFD}.pdf", "{hidden:?}");
        }
        // Nothing hides behind what was made visible, nor behind what was taken away.
        assert_eq!(
            plain("a\u{200D}\u{200D}\u{200D}", 100),
            "a\u{FFFD}\u{FFFD}\u{FFFD}"
        );
        assert_eq!(plain("\n\u{FE0F}", 100), "\u{240A}\u{FFFD}");
        assert_eq!(plain("a\u{202E}\u{200D}", 100), "a\u{FFFD}");
        // A selector whose keycap is cut off would hide.
        assert_eq!(plain("1\u{FE0F}\u{20E3}", 7), "1\u{FE0F}\u{20E3}");
        assert_eq!(plain("1\u{FE0F}\u{20E3}", 6), "1\u{FFFD}");
    }

    #[test]
    fn invisible_characters_are_the_ignorable_ones_scripts_do_not_need() {
        let count = |test: fn(char) -> bool| ('\0'..=char::MAX).filter(|&c| test(c)).count();
        // Default_Ignorable_Code_Point has 4,174 code points in Unicode 18.0.0, among them the
        // 260 variation selectors, the two joiners and the 12 direction controls.
        assert_eq!(count(is_bidi_control), 12);
        // Two separators and three annotation characters are added to it.
        assert_eq!(count(is_invisible), 4174 - 260 - 2 - 12 + 5);
        assert_eq!(count(is_variation_selector), 260);
        assert_eq!(count(is_joiner), 2);
        assert!(INVISIBLE.iter().all(|(first, last)| first <= last));
        assert!(INVISIBLE.windows(2).all(|pair| pair[0].1 < pair[1].0));
        for c in [
            '\u{AD}',
            '\u{34F}',
            '\u{115F}',
            '\u{180E}',
            '\u{200B}',
            '\u{2060}',
            '\u{2063}',
            '\u{206F}',
            '\u{3164}',
            '\u{FEFF}',
            '\u{FFA0}',
            '\u{2028}',
            '\u{2029}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{E0001}',
            '\u{E0041}',
            '\u{E007F}',
        ] {
            assert!(is_invisible(c) && !is_bidi_control(c), "{c:?}");
        }
        for c in [
            // The joiners and the variation selectors.
            '\u{200C}',
            '\u{200D}',
            '\u{180B}',
            '\u{180D}',
            '\u{180F}',
            '\u{FE00}',
            '\u{FE0F}',
            '\u{E0100}',
            '\u{E01EF}',
            // Direction controls are told apart.
            '\u{200E}',
            '\u{202E}',
            '\u{2066}',
            '\u{61C}',
            // And what can be seen.
            'a',
            ' ',
            '\u{A0}',
            '\u{301}',
            '漢',
        ] {
            assert!(!is_invisible(c), "{c:?}");
        }
    }

    #[test]
    fn cut_at_a_character_boundary() {
        assert_eq!(plain("ab漢", 4), "ab");
        assert_eq!(plain("ab漢", 5), "ab漢");
        let mut s = String::from("ab漢");
        truncate(&mut s, 3);
        assert_eq!(s, "ab");
    }

    proptest! {
        #[test]
        fn plain_output_is_bounded_and_has_no_controls(text in any::<String>(), max in 0usize..64) {
            let out = plain(&text, max);
            prop_assert!(out.len() <= max);
            prop_assert!(!out.chars().any(|c| c.is_control() || is_bidi_control(c)));
        }

        #[test]
        fn plain_output_hides_nothing_and_stays_as_it_is(
            characters in proptest::collection::vec(
                prop_oneof![
                    any::<char>(),
                    prop::sample::select(vec![
                        'a', '1', '#', '\n', '\u{7F}', '\u{9B}', '\u{AD}', '\u{200B}', '\u{200C}',
                        '\u{200D}', '\u{202E}', '\u{20E3}', '\u{2420}', '\u{FE0F}', '\u{FFFD}',
                        '\u{E0100}', '\u{E0041}', '👩', '\u{94D}',
                    ]),
                ],
                0..24,
            ),
            max in 0usize..64,
        ) {
            let out = plain(&String::from_iter(characters), max);
            prop_assert!(out.len() <= max);
            prop_assert_eq!(plain(&out, max), out.as_str());
            prop_assert_eq!(plain(&out, usize::MAX), out.as_str());
            let shown: Vec<char> = out.chars().collect();
            for (at, &c) in shown.iter().enumerate() {
                prop_assert!(!c.is_control() && !is_bidi_control(c) && !is_invisible(c));
                let previous = at.checked_sub(1).map(|before| shown[before]);
                prop_assert!(!hides_where_it_stands(previous, c, shown.get(at + 1).copied()));
            }
        }
    }
}
