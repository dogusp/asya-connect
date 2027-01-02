//! Text a server wrote, made safe to show as plain text (DESIGN principle 7, the
//! `untrusted-remote` skill): control characters made visible, bidirectional controls removed,
//! length bounded.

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
/// Unicode control pictures (`␛`, `␤`…), C1 controls the replacement character. Bidirectional
/// controls become nothing. Anything else is returned as it is.
pub fn visible(c: char) -> Option<char> {
    match c {
        '\u{0}'..='\u{1f}' => char::from_u32(0x2400 + c as u32),
        '\u{7f}' => Some('\u{2421}'),
        '\u{80}'..='\u{9f}' => Some('\u{FFFD}'),
        c if is_bidi_control(c) => None,
        c => Some(c),
    }
}

/// `text` with every control character made visible ([`visible`]), cut at a character boundary
/// to at most `max_bytes` bytes.
pub fn plain(text: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max_bytes));
    for c in text.chars().filter_map(visible) {
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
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
        assert_eq!(
            plain("İstanbul: vim ~/notes 漢字 👩‍👧", 100),
            "İstanbul: vim ~/notes 漢字 👩‍👧"
        );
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
    }
}
