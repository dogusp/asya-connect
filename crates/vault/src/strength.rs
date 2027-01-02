//! How hard a new password is to guess, for the bar under the field where it is typed, and the one rule that
//! refuses some.
//!
//! **The rule:** a password somebody makes up has at least [`MIN_PASSWORD_CHARS`] characters, the floor of
//! NIST SP 800-63B. It holds for a new vault, a changed password and an export, and never for opening:
//! [`check_new_password`].
//!
//! **The advice** ([`PasswordAdvice::of`]) is an estimate of the guesses it takes somebody who knows how people
//! make passwords: known words first, then rows of the keyboard and the alphabet, repetitions and years, and
//! for the rest the characters one by one, where a word that is not known costs less than random
//! letters. It is meant to err on the low side, and it is advice: nobody's password is refused for it.
//!
//! Written here and not taken from the `zxcvbn` crate (read at 3.1.2), which knows more words, but copies
//! the password and its parts into ordinary strings that nothing wipes, one for each pattern it looks for, and
//! brings a regular expression engine and 800 KB of word lists. This one reads the password where it is and
//! keeps nothing of it: what it returns says how strong and why, in words that are the same for everybody.

use std::fmt;

use secrecy::{ExposeSecret, SecretString};

use crate::error::VaultError;

/// The fewest characters (Unicode scalar values) of a new password.
pub const MIN_PASSWORD_CHARS: usize = 8;
/// So many characters are looked at. Whoever types more has enough.
const MAX_LOOKED_AT: usize = 128;

/// Refuses a new password that is too short. Never ask this of a password that opens something.
///
/// # Errors
/// [`VaultError::EmptyPassword`], [`VaultError::PasswordTooShort`].
pub fn check_new_password(password: &SecretString) -> Result<(), VaultError> {
    let text = password.expose_secret();
    if text.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    if is_too_short(text) {
        return Err(VaultError::PasswordTooShort {
            min: MIN_PASSWORD_CHARS,
        });
    }
    Ok(())
}

fn is_too_short(text: &str) -> bool {
    text.chars().take(MIN_PASSWORD_CHARS).count() < MIN_PASSWORD_CHARS
}

/// How strong a password is, in the steps of the bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PasswordStrength {
    /// It is refused ([`check_new_password`]). No part of the bar.
    TooShort,
    /// One part of four.
    Weak,
    /// Two parts.
    Fair,
    /// Three parts.
    Strong,
    /// All four.
    VeryStrong,
}

impl PasswordStrength {
    /// How many of the bar's four parts are lit.
    #[must_use]
    pub const fn parts(self) -> u8 {
        match self {
            Self::TooShort => 0,
            Self::Weak => 1,
            Self::Fair => 2,
            Self::Strong => 3,
            Self::VeryStrong => 4,
        }
    }
}

impl fmt::Display for PasswordStrength {
    /// The word beside the bar.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooShort => "Too short",
            Self::Weak => "Weak",
            Self::Fair => "Fair",
            Self::Strong => "Strong",
            Self::VeryStrong => "Very strong",
        })
    }
}

/// Why a password is not stronger, or what would make it so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PasswordHint {
    /// It has fewer than [`MIN_PASSWORD_CHARS`] characters.
    TooShort,
    /// Most of it are words that are tried first.
    Common,
    /// Most of it is a row of the keyboard, of the alphabet or of numbers.
    Row,
    /// Most of it repeats.
    Repeats,
    /// Nothing of that: it is only not long enough.
    Longer,
}

impl fmt::Display for PasswordHint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "Use at least {MIN_PASSWORD_CHARS} characters."),
            Self::Common => f.write_str("Common words and names are tried first."),
            Self::Row => f.write_str("Rows such as 1234 or qwerty are tried first."),
            Self::Repeats => f.write_str("Repeating something adds little."),
            Self::Longer => f.write_str("Add a word or two: longer is stronger."),
        }
    }
}

/// What to tell the user about a password while it is typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PasswordAdvice {
    /// How strong it is.
    pub strength: PasswordStrength,
    /// One reason or hint, unless it is strong.
    pub hint: Option<PasswordHint>,
}

impl PasswordAdvice {
    /// Looks at `password`, and keeps nothing of it. Quick enough for every key that is pressed.
    #[must_use]
    pub fn of(password: &SecretString) -> Self {
        let text = password.expose_secret();
        if is_too_short(text) {
            return Self {
                strength: PasswordStrength::TooShort,
                hint: Some(PasswordHint::TooShort),
            };
        }
        let found = estimate(text);
        let strength = match found.tenths / 10 {
            ..32 => PasswordStrength::Weak,
            32..50 => PasswordStrength::Fair,
            50..70 => PasswordStrength::Strong,
            _ => PasswordStrength::VeryStrong,
        };
        Self {
            strength,
            hint: (strength < PasswordStrength::Strong).then(|| found.hint()),
        }
    }
}

/// What a password is made of: how many characters of each kind, and what guessing it takes.
#[derive(Default)]
struct Found {
    /// The guesses' logarithm to base 2, in tenths.
    tenths: u32,
    chars: usize,
    common: usize,
    row: usize,
    repeats: usize,
}

impl Found {
    fn hint(&self) -> PasswordHint {
        let kinds = [
            (self.common, PasswordHint::Common),
            (self.row, PasswordHint::Row),
            (self.repeats, PasswordHint::Repeats),
        ];
        kinds
            .into_iter()
            .max_by_key(|(chars, _)| *chars)
            .filter(|(chars, _)| chars * 2 >= self.chars)
            .map_or(PasswordHint::Longer, |(_, hint)| hint)
    }
}

/// A part of a password that somebody would try as a whole.
struct Part {
    hint: PasswordHint,
    chars: usize,
    tenths: u32,
}

fn estimate(text: &str) -> Found {
    let end = text
        .char_indices()
        .nth(MAX_LOOKED_AT)
        .map_or(text.len(), |(at, _)| at);
    let text = text.get(..end).unwrap_or(text);
    let mut found = Found::default();
    let mut letters = Letters::default();
    let mut rest = text;
    while let Some(first) = rest.chars().next() {
        let before = text.len() - rest.len();
        let parts = [
            common_word(rest),
            row(rest),
            year(rest),
            repetition(text, before),
        ];
        let part = parts.into_iter().flatten().max_by_key(|part| part.chars);
        let chars = if let Some(part) = part {
            found.tenths += part.tenths;
            match part.hint {
                PasswordHint::Common => found.common += part.chars,
                PasswordHint::Row => found.row += part.chars,
                _ => found.repeats += part.chars,
            }
            letters = Letters::default();
            part.chars
        } else {
            found.tenths += letters.cost(first);
            1
        };
        found.chars += chars;
        let next = rest
            .char_indices()
            .nth(chars)
            .map_or(rest.len(), |(at, _)| at);
        rest = rest.get(next..).unwrap_or_default();
    }
    found
}

/// The letters just before, which make the next one easier to guess in a word.
#[derive(Default)]
struct Letters {
    count: u32,
    after_lower: bool,
}

impl Letters {
    /// What one character costs that belongs to nothing known.
    fn cost(&mut self, character: char) -> u32 {
        if character.is_alphabetic() {
            let upper = character.is_uppercase();
            if upper && self.after_lower {
                // A capital in the middle: no word goes on here.
                self.count = 0;
            }
            self.count += 1;
            self.after_lower = !upper;
            return match self.count {
                1 | 2 => 47 + if upper { 10 } else { 0 },
                _ => 15,
            };
        }
        *self = Self::default();
        match character {
            ' ' | '-' | '_' | '.' => 15,
            '0'..='9' => 33,
            _ => 50,
        }
    }
}

/// How many binary digits `number` has, in tenths.
fn bits(number: usize) -> u32 {
    (usize::BITS - number.leading_zeros()) * 10
}

/// The longest known word `rest` begins with, in any case and with the usual digits for letters.
fn common_word(rest: &str) -> Option<Part> {
    COMMON
        .split_ascii_whitespace()
        .filter_map(|word| {
            let mut characters = rest.chars();
            let mut changed = false;
            for letter in word.chars() {
                let typed = characters.next()?;
                if typed != letter {
                    changed = true;
                    if typed.to_ascii_lowercase() != letter && !stands_for(typed, letter) {
                        return None;
                    }
                }
            }
            Some(Part {
                hint: PasswordHint::Common,
                chars: word.len(),
                tenths: 90 + if changed { 15 } else { 0 },
            })
        })
        .max_by_key(|part| part.chars)
}

fn stands_for(typed: char, letter: char) -> bool {
    matches!(
        (typed, letter),
        ('0', 'o')
            | ('1' | '!', 'i' | 'l')
            | ('3', 'e')
            | ('4' | '@', 'a')
            | ('5' | '$', 's')
            | ('7', 't')
    )
}

/// A row that `rest` begins with: of the alphabet or the numbers, up or down, or of a keyboard.
fn row(rest: &str) -> Option<Part> {
    let counted = [true, false].map(|up| {
        pairs(rest, |a, b| {
            let same_kind = (a.is_ascii_digit() && b.is_ascii_digit())
                || (a.is_ascii_lowercase() && b.is_ascii_lowercase());
            let (low, high) = if up { (a, b) } else { (b, a) };
            same_kind && u32::from(high) == u32::from(low) + 1
        })
    });
    let typed = KEYBOARD.map(|keys| {
        let place = |key: char| keys.chars().position(|other| other == key);
        [true, false].map(|forwards| {
            pairs(rest, |a, b| match (place(a), place(b)) {
                (Some(a), Some(b)) if forwards => b == a + 1,
                (Some(a), Some(b)) => a == b + 1,
                _ => false,
            })
        })
    });
    let chars = typed.into_iter().flatten().chain(counted).max()?;
    // Three letters in a row are in many words; three digits are not in any.
    let least = if rest.starts_with(|first: char| first.is_ascii_digit()) {
        3
    } else {
        4
    };
    (chars >= least).then(|| Part {
        hint: PasswordHint::Row,
        chars,
        tenths: 50 + bits(chars),
    })
}

/// How many characters `rest` begins with of which each goes with the next. Capitals are as small letters.
fn pairs(rest: &str, goes_on: impl Fn(char, char) -> bool) -> usize {
    let mut characters = rest.chars().map(|character| character.to_ascii_lowercase());
    let Some(mut last) = characters.next() else {
        return 0;
    };
    1 + characters
        .take_while(|next| {
            let goes = goes_on(last, *next);
            last = *next;
            goes
        })
        .count()
}

/// A year of a lifetime.
fn year(rest: &str) -> Option<Part> {
    let digits = rest.chars().take_while(char::is_ascii_digit).count();
    let is_one = digits == 4 && (rest.starts_with("19") || rest.starts_with("20"));
    is_one.then_some(Part {
        hint: PasswordHint::Common,
        chars: 4,
        tenths: 70,
    })
}

/// What `text` has from `at` on that it had before.
fn repetition(text: &str, at: usize) -> Option<Part> {
    let rest = text.get(at..)?;
    let chars = text
        .char_indices()
        .take_while(|(start, _)| *start < at)
        .filter_map(|(start, _)| text.get(start..))
        .map(|earlier| {
            earlier
                .chars()
                .zip(rest.chars())
                .take_while(|(a, b)| a == b)
                .count()
        })
        .max()?;
    (chars >= 3).then(|| Part {
        hint: PasswordHint::Repeats,
        chars,
        tenths: 10 + bits(at) + bits(chars),
    })
}

/// The rows of the keyboards in use, and their columns.
const KEYBOARD: [&str; 9] = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "qwertzuiop",
    "yxcvbnm",
    "azertyuiop",
    "qsdfghjklm",
    "1q2w3e4r5t6y7u8i9o0p",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm",
];

/// Words and names that are in every list of leaked passwords, in small letters.
const COMMON: &str = "
    password passwort passwords passw0rd pass parola sifre secret welcome admin administrator root user guest
    login letmein access master default changeme change test testing temp hello love iloveyou loveyou lovely
    babygirl baby princess prince queen king angel angels monkey dragon tiger lion eagle horse wolf bear
    dolphin chicken rabbit puppy kitty turtle spider snake shark panda butterfly flower flowers rose sunshine
    sunday monday tuesday wednesday thursday friday saturday january february march april june july august
    september october november december spring summer autumn winter rainbow shadow silver golden gold diamond
    orange purple yellow green blue black white pink cherry banana cookie chocolate cheese pepper
    ginger peanut coffee pizza football baseball basketball soccer hockey tennis golf rangers arsenal
    chelsea liverpool barcelona madrid juventus galatasaray fenerbahce besiktas yankees cowboys steelers
    eagles lakers bulls superman batman spiderman pokemon pikachu naruto starwars matrix gandalf hunter
    hunting fishing killer ninja warrior samurai pirate wizard magic phoenix thunder lightning storm
    freedom forever family friend friends mother father mommy daddy sister brother money lucky happy smile
    sweet fuckyou jesus christ blessed heaven faith hope peace trust trustno
    whatever nothing something anything computer internet google facebook youtube windows linux apple samsung
    android iphone server network system database oracle cisco router switch backup office company work home
    school student teacher doctor nurse police soldier captain general major music guitar piano drummer
    metallica nirvana slipknot rockstar hiphop dance dancer movie camera mustang corvette ferrari porsche
    mercedes toyota honda yamaha suzuki harley ducati jordan michael michelle jennifer jessica ashley amanda
    daniel david joseph joshua matthew andrew anthony robert thomas charlie charles george william james
    john johnny richard steven martin patrick peter paul mark kevin brian jason justin brandon austin dallas
    hannah nicole samantha sophie emma olivia isabella elizabeth victoria maria anna laura sarah rachel
    rebecca melissa stephanie natasha andrea claudia alexander alexandra nicholas benjamin jonathan
    christian christopher sebastian carlos miguel alejandro fernando mohamed muhammad ahmed mehmet mustafa
    ayse fatma istanbul ankara turkey london paris berlin america canada australia germany france italy
    brazil mexico england scotland ireland texas florida california newyork chicago boston denver
    connect vault asya remote desktop terminal security secure private account personal number letter
    correct battery staple";

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn advice(text: &str) -> PasswordAdvice {
        PasswordAdvice::of(&SecretString::from(text))
    }

    #[test]
    fn a_new_password_has_eight_characters() {
        let check = |text: &str| check_new_password(&SecretString::from(text));
        assert!(matches!(check(""), Err(VaultError::EmptyPassword)));
        for short in ["a", "1234567", "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"] {
            assert!(matches!(
                check(short),
                Err(VaultError::PasswordTooShort { min: 8 })
            ));
            assert_eq!(advice(short).strength, PasswordStrength::TooShort);
            assert_eq!(advice(short).hint, Some(PasswordHint::TooShort));
        }
        // Weak is no reason to refuse.
        for long in [
            "password",
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
        ] {
            assert!(check(long).is_ok());
        }
    }

    #[test]
    fn what_is_tried_first_is_weak_and_says_why() {
        for (text, hint) in [
            ("password", PasswordHint::Common),
            ("P@ssw0rd", PasswordHint::Common),
            ("Password1", PasswordHint::Common),
            ("iloveyou", PasswordHint::Common),
            ("Summer2026", PasswordHint::Common),
            ("liverpool1990", PasswordHint::Common),
            ("12345678", PasswordHint::Row),
            ("87654321", PasswordHint::Row),
            ("abcdefgh", PasswordHint::Row),
            ("Qwertyuiop", PasswordHint::Row),
            ("1q2w3e4r5t", PasswordHint::Row),
            ("1qaz2wsx", PasswordHint::Row),
            ("aaaaaaaaaaaaaaaa", PasswordHint::Repeats),
            ("kpkpkpkpkpkpkpkp", PasswordHint::Repeats),
            ("wuchtig4", PasswordHint::Longer),
        ] {
            let advice = advice(text);
            assert_eq!(advice.strength, PasswordStrength::Weak, "{text}");
            assert_eq!(advice.hint, Some(hint), "{text}");
        }
    }

    #[test]
    fn longer_and_less_expected_is_stronger() {
        for (text, strength) in [
            ("xK9$vTq2", PasswordStrength::Fair),
            ("quiet marble lantern", PasswordStrength::Fair),
            ("xK9$vTq2Rm!7", PasswordStrength::Strong),
            ("quiet marble lantern voyage", PasswordStrength::Strong),
            ("xK9$vTq2Rm!7bW#4", PasswordStrength::VeryStrong),
            (
                "quiet marble lantern voyage cactus",
                PasswordStrength::VeryStrong,
            ),
        ] {
            let advice = advice(text);
            assert_eq!(advice.strength, strength, "{text}");
            assert_eq!(
                advice.hint.is_none(),
                strength >= PasswordStrength::Strong,
                "{text}"
            );
        }
        // To say it all again is not.
        let once = estimate("quiet marble").tenths;
        assert!(estimate("quiet marblequiet marble").tenths < once + 120);
    }

    #[test]
    fn a_long_text_is_looked_at_in_part() {
        let long = "xK9$vTq2Rm!7bW#4".repeat(100_000);
        assert!(estimate(&long).chars <= MAX_LOOKED_AT);
        let random: String = ('!'..='~')
            .cycle()
            .step_by(37)
            .take(MAX_LOOKED_AT + 50)
            .collect();
        assert_eq!(estimate(&random).chars, MAX_LOOKED_AT);
    }

    #[test]
    fn the_words_are_as_they_are_looked_for() {
        for word in COMMON.split_ascii_whitespace() {
            assert!(word.len() >= 4, "{word}");
            let plain = |c: char| c.is_ascii_lowercase() || c == '0';
            assert!(word.chars().all(plain), "{word}");
        }
    }

    #[test]
    fn the_bar_has_four_parts() {
        let all = [
            PasswordStrength::TooShort,
            PasswordStrength::Weak,
            PasswordStrength::Fair,
            PasswordStrength::Strong,
            PasswordStrength::VeryStrong,
        ];
        assert_eq!(all.map(PasswordStrength::parts), [0, 1, 2, 3, 4]);
        assert!(all.is_sorted());
    }

    proptest! {
        /// Whatever is typed, in any writing: an answer, and every character counted once.
        #[test]
        fn anything_can_be_typed(text in any::<String>()) {
            let found = estimate(&text);
            prop_assert_eq!(found.chars, text.chars().count().min(MAX_LOOKED_AT));
            let advice = advice(&text);
            prop_assert_eq!(
                advice.strength == PasswordStrength::TooShort,
                text.chars().count() < MIN_PASSWORD_CHARS
            );
        }
    }
}
