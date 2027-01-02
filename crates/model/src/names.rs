//! The name rule (DESIGN "Names", ARCHITECTURE 3.1): a name is used once per folder, compared
//! after Unicode normalisation under full, locale-free case folding, and Asya Connect writes names
//! in NFC. This is the one implementation: sources refuse a taken name with it, a duplicate
//! counts on with [`copy_name`] (" (copy)", " (copy 2)"), and a move and an import find the next
//! free name with [`unique_name`] (" (2)", " (3)").
//!
//! Two names are the same when their **canonical caseless match** holds (the Unicode Standard,
//! section 3.13, D145): `NFD(fold(NFD(a))) == NFD(fold(NFD(b)))`, with `fold` the full case
//! folding of CaseFolding.txt (statuses C and F; never the Turkic T mappings, which depend on a
//! language). This is the DESIGN's "NFC forms equal under full case folding" made exact: folding
//! can leave text that is not normalised (U+0345 COMBINING GREEK YPOGEGRAMMENI folds to an iota
//! that reorders), so the standard decomposes before and after folding. The result is the same
//! for every computer and language: "Web", "WEB" and "web" are one name; "é" written as one code
//! point or as "e" and a combining accent is one name; "²" and "2" are two (NFKC would join
//! them).

use std::collections::{HashMap, HashSet};

use unicode_normalization::UnicodeNormalization;

use crate::fold_table::FOLDS;
use crate::text::Name;

/// The Unicode version of the rule: of its case folding, of the normalisation it uses and of the
/// character tables names are checked with.
pub const UNICODE_VERSION: (u8, u8, u8) = crate::fold_table::UNICODE_VERSION;

/// The full case folding of one character: what it folds to, or `None` when it folds to itself.
fn fold_char(c: char) -> Option<&'static str> {
    FOLDS
        .binary_search_by(|(from, _)| from.cmp(&c))
        .ok()
        .and_then(|at| FOLDS.get(at))
        .map(|(_, to)| *to)
}

/// `text` under full case folding.
fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match fold_char(c) {
            Some(to) => out.push_str(to),
            None => out.push(c),
        }
    }
    out
}

/// The key two names are compared by: `NFD(fold(NFD(name)))`, Unicode's canonical caseless
/// match (module docs). Two names are the same exactly when their keys are equal.
#[must_use]
pub fn name_key(name: &str) -> String {
    let decomposed: String = name.nfd().collect();
    fold(&decomposed).nfd().collect()
}

/// Whether `a` and `b` are the same name under the rule.
#[must_use]
pub fn same_name(a: &str, b: &str) -> bool {
    name_key(a) == name_key(b)
}

/// `text` in NFC, the form Asya Connect writes names in.
#[must_use]
pub fn to_nfc(text: &str) -> String {
    text.nfc().collect()
}

impl Name {
    /// This name in NFC, the form Asya Connect writes names in. A few characters are longer in
    /// NFC (those Unicode excludes from composition, such as U+0958); a name that would pass its
    /// longest length that way is kept as it is.
    #[must_use]
    pub fn to_nfc(&self) -> Self {
        Self::new(to_nfc(self.as_str())).unwrap_or_else(|_| self.clone())
    }
}

/// How a number is written after a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Numbering {
    /// " (2)", " (3)"…
    Plain,
    /// " (copy)", " (copy 2)", " (copy 3)"…
    Copy,
}

impl Numbering {
    /// The first number given.
    fn first(self) -> u32 {
        match self {
            Self::Plain => 2,
            Self::Copy => 1,
        }
    }

    /// The suffix for number `n`.
    fn suffix(self, n: u32) -> String {
        match self {
            Self::Plain => format!(" ({n})"),
            Self::Copy if n == 1 => " (copy)".to_owned(),
            Self::Copy => format!(" (copy {n})"),
        }
    }
}

/// The names taken in one folder, by their keys. Names are only ever added.
#[derive(Debug, Clone, Default)]
pub struct NameSet {
    keys: HashSet<String>,
    /// Where the search for a free number goes on: for a numbering, a length of its suffix (in
    /// characters) and the key of the base as it is cut for that length, the lowest number of
    /// that length not known to be taken. Every lower one of that length is taken, and stays so,
    /// so a folder of many equal names (an import may be made of them) is numbered without
    /// trying the same numbers again for each.
    ///
    /// Keyed by the base **as cut**, not by the whole name: different long names are cut to the
    /// same base and compete for the same numbers, and two spellings of one name ("ß", "ss")
    /// can be cut to different ones.
    next: HashMap<(Numbering, usize, String), u32>,
    /// How many numbered names were tried.
    #[cfg(test)]
    tries: usize,
}

impl NameSet {
    /// No names.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The names of a folder's items as they are, in any form.
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        let mut set = Self::new();
        for name in names {
            set.insert(name);
        }
        set
    }

    /// Whether `name` is taken.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.keys.contains(&name_key(name))
    }

    /// Takes `name`; `false` if it was taken already.
    pub fn insert(&mut self, name: &str) -> bool {
        self.keys.insert(name_key(name))
    }

    /// How many names are taken.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no name is taken.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Takes the first of `base` with the numbers of `numbering` that is free. The result is the
    /// one a search from the first number would find ([`Self::next`] only skips numbers known to
    /// be taken); `None` when every number up to [`MAX_SUFFIX`] is taken.
    fn take_numbered(&mut self, base: &str, numbering: Numbering) -> Option<Name> {
        let mut lowest = numbering.first();
        while lowest <= MAX_SUFFIX {
            // The numbers whose suffixes are as long as this one's: the base is cut alike.
            let length = numbering.suffix(lowest).chars().count();
            let highest = last_of_length(numbering, lowest);
            let cut = cut_base(base, &numbering.suffix(lowest))?;
            let key = (numbering, length, name_key(&cut));
            let mut n = self.next.get(&key).copied().unwrap_or(lowest);
            let mut found = None;
            while n <= highest && found.is_none() {
                #[cfg(test)]
                {
                    self.tries += 1;
                }
                // Valid with the first suffix of this length, so with every one: they differ in
                // digits only.
                found = Name::new(format!("{cut}{}", numbering.suffix(n)))
                    .ok()
                    .filter(|candidate| self.insert(candidate.as_str()));
                n += 1;
            }
            self.next.insert(key, n);
            if found.is_some() {
                return found;
            }
            lowest = highest + 1;
        }
        None
    }
}

/// The highest number tried before giving up: a folder holds at most 100,000 items (the source
/// limit), so a free one is always found well before it.
const MAX_SUFFIX: u32 = 1_000_000;

/// The highest number (at most [`MAX_SUFFIX`]) whose suffix is as long as that of `n`.
fn last_of_length(numbering: Numbering, n: u32) -> u32 {
    if numbering == Numbering::Copy && n == 1 {
        // " (copy)" has no number.
        return 1;
    }
    let mut last = 9u32;
    while last < n {
        // `n` is at most MAX_SUFFIX, so this stays below ten times that.
        last = last * 10 + 9;
    }
    last.min(MAX_SUFFIX)
}

/// `base` cut so that it and `suffix` fit in [`Name::MAX_CHARS`], its end trimmed of white space
/// and of a joiner left without the character it joins. `None` only when nothing of it can stay.
fn cut_base(base: &str, suffix: &str) -> Option<String> {
    let room = Name::MAX_CHARS.saturating_sub(suffix.chars().count());
    let mut cut: String = base.chars().take(room).collect();
    while !cut.is_empty() {
        let trimmed = cut.trim_end();
        if Name::new(format!("{trimmed}{suffix}")).is_ok() {
            return Some(trimmed.to_owned());
        }
        cut.pop();
    }
    None
}

/// `name` in NFC, or the first of "`name` (2)", "`name` (3)"… that is not taken in `taken`; the
/// chosen name is then taken. Returns the name and whether it differs from `name` by more than
/// its normalisation. A base too long for its suffix is cut, so the result always fits in
/// [`Name::MAX_CHARS`].
///
/// `None` only when every suffix up to a million is taken, which a folder within the source
/// limits cannot reach.
#[must_use]
pub fn unique_name(name: &Name, taken: &mut NameSet) -> Option<(Name, bool)> {
    let normalised = name.to_nfc();
    if taken.insert(normalised.as_str()) {
        return Some((normalised, false));
    }
    taken
        .take_numbered(normalised.as_str(), Numbering::Plain)
        .map(|name| (name, true))
}

/// The name of a copy of `name` next to the names `taken`: "web-02 (copy)", then
/// "web-02 (copy 2)", "web-02 (copy 3)"…, in NFC; the chosen name is then taken. A copy of a copy
/// counts on from the original's name ("web-02 (copy)" gives "web-02 (copy 2)"). A base too long
/// for its suffix is cut.
///
/// `None` only when every suffix up to a million is taken, as for [`unique_name`].
#[must_use]
pub fn copy_name(name: &Name, taken: &mut NameSet) -> Option<Name> {
    let normalised = name.to_nfc();
    taken.take_numbered(without_copy_suffix(normalised.as_str()), Numbering::Copy)
}

/// `name` without the suffix [`copy_name`] adds: "web (copy 3)" is "web".
fn without_copy_suffix(name: &str) -> &str {
    let Some((base, rest)) = name.rsplit_once(" (copy") else {
        return name;
    };
    let numbered = rest
        .strip_prefix(' ')
        .and_then(|r| r.strip_suffix(')'))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    if (rest == ")" || numbered) && !base.is_empty() {
        base
    } else {
        name
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn the_tables_and_the_normaliser_agree() {
        // The folding table, the character tables and the NFD must come from one Unicode
        // version; when the normaliser moves on, regenerate the tables (tools/case_folding.py,
        // tools/unicode_tables.py).
        assert_eq!(UNICODE_VERSION, unicode_normalization::UNICODE_VERSION);
        assert_eq!(UNICODE_VERSION, crate::unicode_tables::UNICODE_VERSION);
        assert!(FOLDS.windows(2).all(|pair| pair[0].0 < pair[1].0));
    }

    #[test]
    fn case_and_composition_do_not_make_another_name() {
        assert!(same_name("Web", "WEB"));
        assert!(same_name("web", "wEb"));
        assert!(same_name("caf\u{e9}", "cafe\u{301}"));
        assert!(same_name("CAF\u{c9}", "cafe\u{301}"));
        // Full folding: ß is ss, and so is the capital ẞ.
        assert!(same_name("Stra\u{df}e", "STRASSE"));
        assert!(same_name("\u{1e9e}", "ss"));
        // Greek final sigma folds like the other sigmas.
        assert!(same_name("\u{3a3}\u{39f}\u{3a3}", "\u{3c3}\u{3bf}\u{3c2}"));
        // The ypogegrammeni reorders after folding: why the rule decomposes twice.
        assert!(same_name("\u{1f80}", "\u{3b1}\u{313}\u{345}"));
        assert!(same_name("\u{1f88}", "\u{1f00}\u{3b9}"));
    }

    #[test]
    fn compatibility_forms_stay_apart() {
        // Full case folding joins a ligature with its letters (CaseFolding.txt: FB01; F;
        // 0066 0069), but nothing else NFKC would join.
        assert!(same_name("\u{fb01}le", "FILE"));
        assert!(!same_name("x\u{b2}", "x2"), "a superscript stays apart");
        assert!(!same_name("\u{ff37}eb", "Web"), "full-width W");
        assert!(!same_name("web-01", "web-02"));
        assert!(!same_name("web", "web "));
    }

    #[test]
    fn the_turkish_i_follows_the_default_folding() {
        // Default (not Turkic) folding: I is i, the dotted capital İ is i and a combining dot,
        // and the dotless ı folds to nothing else.
        assert!(same_name("ISTANBUL", "istanbul"));
        assert!(!same_name("\u{130}stanbul", "istanbul"));
        assert!(same_name("\u{130}stanbul", "i\u{307}stanbul"));
        assert!(!same_name("\u{131}zmir", "izmir"));
        assert!(!same_name("\u{131}zmir", "Izmir"));
    }

    #[test]
    fn a_taken_name_gets_the_next_number() {
        let mut taken = NameSet::from_names(["web-01", "Web-01 (2)"]);
        let name = Name::new("WEB-01").unwrap();
        let (chosen, renamed) = unique_name(&name, &mut taken).unwrap();
        assert_eq!(chosen.as_str(), "WEB-01 (3)");
        assert!(renamed);
        let (chosen, renamed) = unique_name(&name, &mut taken).unwrap();
        assert_eq!(chosen.as_str(), "WEB-01 (4)");
        assert!(renamed);
        let (chosen, renamed) = unique_name(&Name::new("db").unwrap(), &mut taken).unwrap();
        assert_eq!((chosen.as_str(), renamed), ("db", false));
    }

    #[test]
    fn names_are_written_in_nfc() {
        let mut taken = NameSet::new();
        let (chosen, renamed) =
            unique_name(&Name::new("cafe\u{301}").unwrap(), &mut taken).unwrap();
        assert_eq!(chosen.as_str(), "caf\u{e9}");
        assert!(!renamed, "normalising is not a rename");
        let (chosen, renamed) = unique_name(&Name::new("caf\u{e9}").unwrap(), &mut taken).unwrap();
        assert_eq!(chosen.as_str(), "caf\u{e9} (2)");
        assert!(renamed);
    }

    #[test]
    fn a_long_name_is_cut_to_make_room() {
        let long = "x".repeat(Name::MAX_CHARS - 5) + " yyyy";
        let name = Name::new(long.clone()).unwrap();
        let mut taken = NameSet::from_names([long.as_str()]);
        let (chosen, _) = unique_name(&name, &mut taken).unwrap();
        // 124 characters are left for the base: 123 x and a space, which is trimmed.
        assert_eq!(chosen.as_str().chars().count(), Name::MAX_CHARS - 1);
        assert!(
            chosen.as_str().ends_with("x (2)"),
            "the cut base is trimmed"
        );
    }

    fn name(text: &str) -> Name {
        Name::new(text).unwrap()
    }

    /// The names `unique_name` gives to `names`, one after the other.
    fn numbered(names: &[&str]) -> Vec<String> {
        let mut taken = NameSet::new();
        names
            .iter()
            .map(|text| unique_name(&name(text), &mut taken).unwrap().0)
            .map(Name::into_string)
            .collect()
    }

    /// The search as it is defined: every number from the first, each tried against the names.
    fn first_free(base: &str, numbering: Numbering, taken: &NameSet) -> Name {
        (numbering.first()..)
            .find_map(|n| {
                let suffix = numbering.suffix(n);
                let candidate = name(&format!("{}{suffix}", cut_base(base, &suffix)?));
                (!taken.contains(candidate.as_str())).then_some(candidate)
            })
            .unwrap()
    }

    #[test]
    fn a_hundred_thousand_equal_names_take_one_try_each() {
        const COUNT: usize = 100_000;
        let mut taken = NameSet::new();
        let web = name("web");
        let mut last = web.clone();
        for _ in 0..COUNT {
            last = unique_name(&web, &mut taken).unwrap().0;
        }
        assert_eq!(last.as_str(), format!("web ({COUNT})"));
        assert_eq!(taken.len(), COUNT);
        // The first name is free as it is; each other one finds its number at once.
        assert_eq!(taken.tries, COUNT - 1);

        let mut taken = NameSet::from_names(["web"]);
        let mut last = web;
        for _ in 0..COUNT {
            last = copy_name(&last, &mut taken).unwrap();
        }
        assert_eq!(last.as_str(), format!("web (copy {COUNT})"));
        assert_eq!(taken.tries, COUNT);
    }

    #[test]
    fn different_long_names_cut_to_one_base_share_its_numbers() {
        // 20,000 different names of the longest length, each twice: every second one is cut to
        // the same base, so they all compete for the same numbers.
        const COUNT: usize = 20_000;
        let mut taken = NameSet::new();
        for n in 0..COUNT {
            let long = name(&format!("{}{n:08}", "x".repeat(Name::MAX_CHARS - 8)));
            assert!(!unique_name(&long, &mut taken).unwrap().1);
            let (chosen, renamed) = unique_name(&long, &mut taken).unwrap();
            assert!(renamed && chosen.as_str().chars().count() <= Name::MAX_CHARS);
        }
        assert_eq!(taken.len(), 2 * COUNT);
        // No number is tried twice, whichever of the names tried it.
        assert_eq!(taken.tries, COUNT);
    }

    #[test]
    fn two_spellings_of_one_name_are_each_cut_as_they_are_written() {
        // 64 times "ß" and 64 times "ss" are one name, but only the second is cut.
        let (short, long) = ("\u{df}".repeat(64), "ss".repeat(64));
        assert!(same_name(&short, &long));
        let given = numbered(&[&short, &short, &long]);
        assert_eq!(given[1], format!("{short} (2)"));
        assert_eq!(given[2], format!("{} (2)", "s".repeat(Name::MAX_CHARS - 4)));
    }

    #[test]
    fn names_that_carry_numbers_already_are_passed_over_in_either_order() {
        assert_eq!(
            numbered(&["a", "a (2)", "a (4)", "a", "a", "a"]),
            ["a", "a (2)", "a (4)", "a (3)", "a (5)", "a (6)"]
        );
        // The numbered ones come after: they are the ones that move on.
        assert_eq!(
            numbered(&["a", "a", "a", "a (2)", "a (4)", "a"]),
            ["a", "a (2)", "a (3)", "a (2) (2)", "a (4)", "a (5)"]
        );
        // Across a length of the number, and taken under another spelling.
        let mut taken = NameSet::from_names(["a"]);
        for n in 2..=12 {
            taken.insert(&format!("A ({n})"));
        }
        assert_eq!(
            unique_name(&name("a"), &mut taken).unwrap().0.as_str(),
            "a (13)"
        );
    }

    #[test]
    fn a_cut_never_leaves_a_joiner_behind() {
        // 128 characters whose cut for " (2)" falls right after the non-joiner, which is allowed
        // only between letters that join.
        let base = format!(
            "{}\u{645}\u{6CC}\u{200C}\u{62E}zzz",
            "x".repeat(Name::MAX_CHARS - 7)
        );
        assert_eq!(base.chars().count(), Name::MAX_CHARS);
        let given = numbered(&[&base, &base]);
        assert!(given[1].ends_with("x\u{645}\u{6CC} (2)"), "{:?}", given[1]);
    }

    #[test]
    fn a_name_longer_in_nfc_than_a_name_can_be_is_kept() {
        // U+0958 is excluded from composition: two characters in NFC.
        assert_eq!(name("\u{958}").to_nfc().as_str(), "\u{915}\u{93C}");
        let long = name(&"\u{958}".repeat(Name::MAX_CHARS));
        assert_eq!(long.to_nfc(), long);
    }

    #[test]
    fn a_copys_name_fits_and_counts_on() {
        let copy = |of: &str, taken: &[&str]| {
            let mut taken = NameSet::from_names(taken.iter().copied());
            copy_name(&name(of), &mut taken).unwrap().into_string()
        };
        let long = copy(&"x".repeat(Name::MAX_CHARS), &[]);
        assert_eq!(long.chars().count(), Name::MAX_CHARS);
        assert!(long.ends_with("x (copy)"));
        assert_eq!(copy("web-02", &[]), "web-02 (copy)");
        // Taken by the name rule, not by spelling.
        let taken = ["WEB-02 (Copy)", "web-02 (copy 2)"];
        assert_eq!(copy("web-02", &taken), "web-02 (copy 3)");
        // A copy of a copy counts on from the original's name.
        assert_eq!(copy("web-02 (copy)", &taken), "web-02 (copy 3)");
        assert_eq!(copy("web-02 (copy 2)", &taken), "web-02 (copy 3)");
        // Only our own suffix is taken off.
        assert_eq!(copy("web (copy of prod)", &[]), "web (copy of prod) (copy)");
        assert_eq!(copy("web (copy x)", &[]), "web (copy x) (copy)");
        // Written in NFC.
        assert_eq!(copy("cafe\u{301}", &[]), "caf\u{e9} (copy)");
    }

    proptest! {
        #[test]
        fn the_numbers_remembered_change_no_result(
            steps in proptest::collection::vec(
                (0usize..6, prop_oneof![Just(None), (1u32..13).prop_map(Some)], any::<bool>()),
                1..60,
            )
        ) {
            // Short names, long ones that are cut alike, and two spellings of one name; each
            // with or without a number of its own, numbered plainly or as a copy.
            let x = |n: usize| "x".repeat(n);
            let bases = [
                "a".to_owned(),
                "A".to_owned(),
                format!("{}aaaa", x(Name::MAX_CHARS - 4)),
                format!("{}bbbb", x(Name::MAX_CHARS - 4)),
                "\u{df}".repeat(64),
                "ss".repeat(64),
            ];
            let mut taken = NameSet::new();
            for (at, number, copy) in steps {
                let text = match number {
                    Some(n) => format!("{} ({n})", bases[at]),
                    None => bases[at].clone(),
                };
                let Ok(given) = Name::new(text) else { continue };
                let (expected, chosen) = if copy {
                    let base = without_copy_suffix(given.as_str());
                    let expected = first_free(base, Numbering::Copy, &taken);
                    (expected, copy_name(&given, &mut taken))
                } else if taken.contains(given.as_str()) {
                    let expected = first_free(given.as_str(), Numbering::Plain, &taken);
                    (expected, unique_name(&given, &mut taken).map(|(name, _)| name))
                } else {
                    (given.clone(), unique_name(&given, &mut taken).map(|(name, _)| name))
                };
                prop_assert_eq!(Some(expected), chosen);
            }
        }

        #[test]
        fn the_key_ignores_composition(text in "\\PC{0,24}") {
            let nfc: String = text.nfc().collect();
            let nfd: String = text.nfd().collect();
            prop_assert_eq!(name_key(&nfc), name_key(&nfd));
            prop_assert_eq!(name_key(&text), name_key(&nfc));
        }

        #[test]
        fn the_key_ignores_case_in_latin_text(text in "[a-zA-Z0-9\u{c0}-\u{ff} ._-]{0,24}") {
            // Upper and lower case are not always inverses of folding in general (uppercasing
            // U+0345 makes a starter of a combining mark), so the property is checked on Latin
            // text, where they are.
            prop_assert_eq!(name_key(&text.to_uppercase()), name_key(&text.to_lowercase()));
        }

        #[test]
        fn the_key_ignores_case_in_every_script(text in "\\PC{0,24}") {
            // Text folded, and text with each character swapped for one that folds to it, have
            // the key of the text itself.
            let decomposed: String = text.nfd().collect();
            prop_assert_eq!(name_key(&fold(&decomposed)), name_key(&text));
            let unfolded: String = decomposed
                .chars()
                .map(|c| {
                    let mut buffer = [0u8; 4];
                    let as_text: &str = c.encode_utf8(&mut buffer);
                    FOLDS
                        .iter()
                        // U+0345 folds to a letter: swapping a letter for it would reorder.
                        .find(|(from, to)| *to == as_text && *from != '\u{345}')
                        .map_or(c, |(from, _)| *from)
                })
                .collect();
            prop_assert_eq!(name_key(&unfolded), name_key(&text));
        }

        #[test]
        fn the_key_is_stable(text in "\\PC{0,24}") {
            let key = name_key(&text);
            prop_assert_eq!(name_key(&key), key.clone());
            let set = NameSet::from_names([text.as_str()]);
            prop_assert!(set.contains(&text));
            prop_assert!(set.contains(&to_nfc(&text)));
        }

        #[test]
        fn unique_names_never_collide(names in proptest::collection::vec("[a-zA-Z\u{e9}\u{c9} ]{1,6}", 1..40)) {
            let mut taken = NameSet::new();
            let mut chosen = Vec::new();
            for raw in names {
                let trimmed = raw.trim();
                let Ok(name) = Name::new(trimmed) else { continue };
                let (name, _) = unique_name(&name, &mut taken).unwrap();
                chosen.push(name);
            }
            for (i, a) in chosen.iter().enumerate() {
                for b in chosen.iter().skip(i + 1) {
                    prop_assert!(!same_name(a.as_str(), b.as_str()), "{a:?} and {b:?}");
                }
            }
        }
    }
}
