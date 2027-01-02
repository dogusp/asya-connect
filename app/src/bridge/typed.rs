//! A password or PIN on its way from the field it was typed into to a type that wipes itself, with as few
//! copies as there can be.
//!
//! QML hands over the **field**, never its text: text that QML reads becomes a string of its script engine,
//! which lies in memory until that engine collects it, at a time nobody chooses. `take_typed`
//! (`cpp/qtglue.cpp`) takes the text out of the field, empties the field, lets [`Typed`] read the
//! characters once, and writes zeros over Qt's buffer when nobody else holds it. What stays in Qt all the
//! same is in ARCHITECTURE section 10.5.

use std::sync::atomic::{AtomicUsize, Ordering};

use asya_connect_core::SecretString;
use cxx_qt::QObject;
use subtle::ConstantTimeEq;

use super::qtglue::ffi;

/// What a field held.
#[derive(Default)]
pub(crate) struct Typed {
    /// `None` when it was no text, or there was no field.
    text: Option<SecretString>,
    /// Whether there was anything in the field.
    any: bool,
}

impl Typed {
    /// Called by `take_typed`, `read_typed` and `read_clipboard`, once, with the text's UTF-16.
    pub(super) fn put(&mut self, units: &[u16]) {
        self.text = text_of(units).map(SecretString::from);
        self.any = !units.is_empty();
    }
}

/// The text, in one piece of memory of exactly its size: a text that grows, or is cut to its size when it
/// becomes a [`SecretString`], would leave copies behind. `None` if half of a character is missing, which
/// must not become another password silently.
fn text_of(units: &[u16]) -> Option<String> {
    let mut length = 0;
    for letter in char::decode_utf16(units.iter().copied()) {
        length += letter.ok()?.len_utf8();
    }
    let mut text = String::with_capacity(length);
    for letter in char::decode_utf16(units.iter().copied()) {
        text.push(letter.ok()?);
    }
    Some(text)
}

/// How often Qt's copy could not be wiped.
static LEFT_BEHIND: AtomicUsize = AtomicUsize::new(0);

/// For the tests: whether what they typed was wiped.
pub(super) fn left_behind() -> usize {
    LEFT_BEHIND.load(Ordering::Relaxed)
}

/// Takes what was typed into `field` and empties it. `None` when it is no text, or there is no field.
///
/// # Safety
///
/// `field` is null or a living object of the Qt thread, on which this is called.
pub(super) unsafe fn take(field: *mut QObject) -> Option<SecretString> {
    let mut typed = Typed::default();
    // SAFETY: the caller's promise above.
    if !unsafe { ffi::take_typed(field, &mut typed) } {
        LEFT_BEHIND.fetch_add(1, Ordering::Relaxed);
        // A part of the interface that reads the field's text holds on to it.
        tracing::warn!(
            "what was typed could not be wiped from Qt's memory: something else holds it"
        );
    }
    typed.text
}

/// What is typed into `field` now, which keeps it: for advice about it while it is typed. `None` as for
/// [`take`], and while nothing is typed.
///
/// # Safety
///
/// As [`take`].
pub(super) unsafe fn read(field: *const QObject) -> Option<SecretString> {
    let mut typed = Typed::default();
    // SAFETY: the caller's promise above.
    unsafe { ffi::read_typed(field, &mut typed) };
    typed.text.filter(|_| typed.any)
}

/// The text on the clipboard, for the user's Paste. `None` when there is none, or it is no text. On the Qt
/// thread.
pub(super) fn pasted() -> Option<SecretString> {
    let mut typed = Typed::default();
    ffi::read_clipboard(&mut typed);
    typed.text.filter(|_| typed.any)
}

/// Called by `same_typed` with the texts where the fields have them. How long it takes says nothing about
/// where they differ; that they differ in length it may tell, which the dots on the screen do too.
pub(super) fn same_units(one: &[u16], other: &[u16]) -> bool {
    one.ct_eq(other).into()
}

/// Whether the same was typed into both fields, which keep it. `false` when one of them is null.
///
/// # Safety
///
/// Each is null or a living object of the Qt thread, on which this is called.
pub(super) unsafe fn same(field: *const QObject, other: *const QObject) -> bool {
    // SAFETY: the caller's promise above.
    unsafe { ffi::same_typed(field, other) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn a_password_arrives_as_it_was_typed_and_never_moves() {
        for password in [
            "",
            "correct horse",
            "pässwörd",
            "пароль",
            "\u{1f511}\u{200d}x",
        ] {
            let text = text_of(&units(password)).unwrap();
            assert_eq!(text, password);
            // As large as its memory: nothing is left behind when it is boxed.
            assert_eq!(text.len(), text.capacity());
        }
    }

    #[test]
    fn two_fields_are_the_same_only_with_every_unit() {
        let password = units("pässwörd \u{1f511}");
        assert!(same_units(&password, &units("pässwörd \u{1f511}")));
        assert!(same_units(&[], &[]));
        for other in ["", "pässwörd ", "Pässwörd \u{1f511}", "pässwörd \u{1f510}"] {
            assert!(!same_units(&password, &units(other)), "{other}");
        }
        // As the vault takes them: another way to write the same letter is another password.
        assert!(!same_units(&units("\u{e4}"), &units("a\u{308}")));
    }

    #[test]
    fn half_a_character_is_no_password() {
        let mut broken = units("ab\u{1f511}");
        broken.pop();
        assert_eq!(text_of(&broken), None);
        assert_eq!(text_of(&[0xdc00]), None);
    }
}
