//! A password that Asya Connect makes up ("Make one" in the editor of a credential), of the system's random
//! numbers.

use asya_connect_core::SecretString;

/// How many letters and digits it has.
pub const LENGTH: usize = 20;

/// What it is made of. Without 0, O, o, 1, I and l, which are mistaken for each other when somebody reads a
/// password out or types it from a screen, and without signs, which some servers refuse. 56 of them make
/// 116 bits with [`LENGTH`].
const SIGNS: &[u8; 56] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";

/// The system gives no random numbers. Nothing is made then.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("this computer gives no random numbers now")]
pub struct NoRandom;

/// A new password.
///
/// # Errors
/// [`NoRandom`].
pub fn make() -> Result<SecretString, NoRandom> {
    make_with(|| getrandom::u32().map_err(|_| NoRandom))
}

fn make_with(mut random: impl FnMut() -> Result<u32, NoRandom>) -> Result<SecretString, NoRandom> {
    loop {
        // As large as it gets: a text that grows would leave a copy of itself behind.
        let mut text = String::with_capacity(LENGTH);
        for _ in 0..LENGTH {
            text.push(sign(&mut random)?);
        }
        let all_kinds = [
            |letter: char| letter.is_ascii_uppercase(),
            |letter: char| letter.is_ascii_lowercase(),
            |letter: char| letter.is_ascii_digit(),
        ]
        .iter()
        .all(|is| text.chars().any(is));
        // Wiped when it is dropped, also the one that is thrown away.
        let made = SecretString::from(text);
        // Many servers want a letter of each kind and a digit. Throwing the others away keeps those that
        // are left as likely as each other.
        if all_kinds {
            return Ok(made);
        }
    }
}

/// One of [`SIGNS`], each as likely as the others.
fn sign(random: &mut impl FnMut() -> Result<u32, NoRandom>) -> Result<char, NoRandom> {
    const COUNT: u32 = SIGNS.len() as u32;
    /// Numbers from here on would make the first signs more likely.
    const END: u32 = u32::MAX - u32::MAX % COUNT;
    loop {
        let number = random()?;
        if number < END {
            return Ok(char::from(SIGNS[(number % COUNT) as usize]));
        }
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_core::SecretBytes;

    use super::*;

    fn text(made: &SecretString) -> String {
        let bytes = SecretBytes::from_secret_string(made);
        String::from_utf8(bytes.expose_secret().to_vec()).unwrap()
    }

    #[test]
    fn it_has_twenty_signs_that_nobody_mistakes() {
        for _ in 0..50 {
            let made = text(&make().unwrap());
            assert_eq!(made.len(), LENGTH);
            assert!(!made.contains(['0', 'O', 'o', '1', 'I', 'l']), "{made}");
            assert!(made.chars().all(|letter| letter.is_ascii_alphanumeric()));
            assert!(made.chars().any(|letter| letter.is_ascii_uppercase()));
            assert!(made.chars().any(|letter| letter.is_ascii_lowercase()));
            assert!(made.chars().any(|letter| letter.is_ascii_digit()));
        }
    }

    #[test]
    fn two_are_never_the_same() {
        assert_ne!(text(&make().unwrap()), text(&make().unwrap()));
    }

    #[test]
    fn each_sign_is_there_once() {
        let mut signs = SIGNS.to_vec();
        signs.sort_unstable();
        signs.dedup();
        assert_eq!(signs.len(), SIGNS.len());
    }

    /// A number that would make some signs more likely is asked for again, and so is a password without a
    /// digit.
    #[test]
    fn what_would_not_be_even_is_thrown_away() {
        let mut first = [u32::MAX, 3].into_iter();
        let drawn = sign(&mut || Ok(first.next().unwrap())).unwrap();
        assert_eq!(drawn, 'D');

        let letters = std::iter::repeat_n(0, LENGTH);
        let mixed = (0..).map(|number| number * 7 % 56);
        let mut numbers = letters.chain(mixed);
        let made = make_with(|| Ok(numbers.next().unwrap())).unwrap();
        assert_ne!(text(&made), "A".repeat(LENGTH));
    }

    #[test]
    fn without_random_numbers_there_is_none() {
        let mut left = 5;
        let made = make_with(|| {
            left -= 1;
            if left == 0 { Err(NoRandom) } else { Ok(7) }
        });
        assert_eq!(made.err(), Some(NoRandom));
    }
}
