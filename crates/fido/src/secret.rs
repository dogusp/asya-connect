//! The PIN of a key and the secret it gives: wiped when dropped, never printed.

use std::fmt;

use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

/// The most bytes of a PIN, in UTF-8 (CTAP 2.1, section 6.5.1).
#[cfg(any(unix, test, feature = "fuzzing"))]
pub(crate) const MAX_PIN_BYTES: usize = 63;

/// A security key's PIN.
#[cfg_attr(
    windows,
    allow(
        dead_code,
        reason = "Windows asks for the PIN itself: it is never read there"
    )
)]
pub struct Pin(Zeroizing<String>);

impl Pin {
    /// Takes the PIN as it was typed. Its length is checked when it is used: a key says how short a PIN may
    /// be, and the answer is another [`PinPrompt`](crate::PinPrompt).
    #[must_use]
    pub fn new(typed: Zeroizing<String>) -> Self {
        if typed.is_ascii() {
            return Self(typed);
        }
        // NFC is at most three times as long in UTF-8 (UAX #15, section 9), so the text is never moved to a
        // larger buffer that leaves the smaller one unwiped.
        let mut text = Zeroizing::new(String::with_capacity(typed.len().saturating_mul(3)));
        text.extend(typed.as_str().nfc());
        Self(text)
    }

    /// The bytes a key gets.
    #[cfg(any(unix, test, feature = "fuzzing"))]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Its length as a key counts it, in code points.
    #[cfg(any(unix, test, feature = "fuzzing"))]
    pub(crate) fn chars(&self) -> usize {
        self.0.chars().count()
    }
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pin(..)")
    }
}

/// The 32 bytes a key computed for one credential and one salt. The vault derives a key pair from them
/// (docs/VAULT-FORMAT.md section 3.4).
pub struct KeySecret(Box<[u8; 32]>);

impl KeySecret {
    /// Takes the 32 bytes out of a longer buffer's reach: copied once, to where they stay.
    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 {
            return None;
        }
        let mut secret = Self(Box::new([0; 32]));
        secret.0.copy_from_slice(bytes);
        Some(secret)
    }

    /// The secret itself, to hand to the vault.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for KeySecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for KeySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeySecret(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(text: &str) -> Pin {
        Pin::new(Zeroizing::new(text.to_owned()))
    }

    #[test]
    fn a_pin_is_sent_in_nfc() {
        assert_eq!(pin("1234").as_bytes(), b"1234");
        // "é" as one and as two code points.
        assert_eq!(pin("e\u{301}123").as_bytes(), pin("\u{e9}123").as_bytes());
        assert_eq!(pin("e\u{301}123").chars(), 4);
        // The character whose NFC grows the most: three times.
        assert_eq!(pin("\u{1D160}").as_bytes().len(), 12);
    }

    #[test]
    fn nothing_secret_is_printed() {
        let secret = KeySecret::from_slice(&[0x41; 32]).unwrap();
        assert_eq!(
            format!("{secret:?} {:?}", pin("8642")),
            "KeySecret(..) Pin(..)"
        );
        assert!(KeySecret::from_slice(&[0; 31]).is_none());
        assert!(KeySecret::from_slice(&[0; 33]).is_none());
    }
}
