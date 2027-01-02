//! Pasting: what is sent, and when to ask first.
//!
//! Pasted text comes from the user's clipboard, which a web page or another program may have
//! filled ("pastejacking"). The rule (2026-12-22), xterm's default (`allowPasteControls: false`):
//!
//! - Control characters other than tab, carriage return and line feed are removed, C1 controls
//!   and DEL too. Without Escape no paste can end bracketed paste early (`ESC [ 201 ~`) and run
//!   the rest as typed commands; without DEL or backspace it cannot erase what the user sees.
//! - Line breaks (`\r\n`, `\n`, `\r`) are sent as carriage returns, as Enter would.
//! - With bracketed paste on (mode 2004) the text goes between `ESC [ 200 ~` and `ESC [ 201 ~`.
//!
//! The window asks before pasting ([`PasteReview::confirmation`]) for two kinds of reason, kept
//! apart in the types because only one of them can be switched off:
//!
//! - **The line-break question** ([`PasteReview::runs_lines_at_once`]): a line break without
//!   bracketed paste would run what is pasted at once. Each user can switch this question off
//!   (ARCHITECTURE section 4.4).
//! - **What may not be what the user saw** ([`PasteWarnings`]): characters that are removed,
//!   direction controls (which can make a command read differently from what runs), invisible
//!   characters, text copied from cells a server hid (concealed, or in its background colour),
//!   and a large paste. Pastejacking works through these, so no setting turns their review off:
//!   [`PasteReview::confirmation`] takes the user's setting and never applies it to them.
//!
//! The window reviews a paste with the bracketed-paste mode of the last frame it drew and sends
//! that mode in each [`crate::PasteChunk`]; the worker refuses the paste if its mode differs by
//! then, so a server cannot switch bracketing off between the review and the paste.

use crate::limits::LARGE_PASTE_BYTES;
use crate::text::{hides_where_it_stands, is_bidi_control, is_invisible};

/// Start of a bracketed paste.
pub const BRACKET_START: &[u8] = b"\x1b[200~";
/// End of a bracketed paste.
pub const BRACKET_END: &[u8] = b"\x1b[201~";

/// Whether a pasted character is removed.
fn removed(c: char) -> bool {
    match c {
        '\t' | '\r' | '\n' => false,
        c => c.is_control(),
    }
}

/// Why a paste is always reviewed, whatever the user's settings say: it may not be what the
/// user saw. All reasons that hold are set together, so the window can name each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PasteWarnings {
    /// It is longer than [`LARGE_PASTE_BYTES`].
    pub large: bool,
    /// Control characters that will be removed.
    pub removed_controls: usize,
    /// Bidirectional control characters (kept: right-to-left text needs some of them).
    pub bidi_controls: usize,
    /// Invisible characters other than those ([`is_invisible`]), and joiners and variation
    /// selectors where no script needs them ([`hides_where_it_stands`]). Kept, as the program may
    /// need them.
    pub invisible: usize,
    /// The text was copied from a terminal selection holding hidden cells: concealed text
    /// (SGR 8) or text drawn in its own background colour.
    pub concealed_source: bool,
}

impl PasteWarnings {
    /// Whether any reason holds.
    pub fn any(&self) -> bool {
        self.large
            || self.removed_controls > 0
            || self.bidi_controls > 0
            || self.invisible > 0
            || self.concealed_source
    }
}

/// What a paste would do, for the window to decide whether to ask the user
/// ([`PasteReview::confirmation`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PasteReview {
    /// Bytes of the text as given.
    pub bytes: usize,
    /// Line breaks in it.
    pub line_breaks: usize,
    /// It ends with a line break (and would run its last line at once without brackets).
    pub ends_with_line_break: bool,
    /// Bracketed paste is on.
    pub bracketed: bool,
    /// The reasons for a review that no setting turns off.
    pub warnings: PasteWarnings,
}

/// Whether and how the window asks before a paste.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasteConfirmation {
    /// Paste at once.
    NotNeeded,
    /// Only the line-break question: pasting runs the lines at once. This is the question the
    /// user can switch off, so the window may offer that here, and only here.
    LineBreaks,
    /// The paste must be reviewed, whatever the settings say.
    Review {
        /// Why; at least one reason holds.
        warnings: PasteWarnings,
        /// It would also run its lines at once. Told in every review, also when the line-break
        /// question is switched off: that setting leaves out a question, not a fact.
        runs_lines_at_once: bool,
    },
}

impl PasteReview {
    /// Whether the paste would run at least one line at once: it has a line break, and the
    /// program in the terminal has not turned on bracketed paste.
    pub fn runs_lines_at_once(&self) -> bool {
        self.line_breaks > 0 && !self.bracketed
    }

    /// Whether to ask before pasting. `ask_line_breaks` is the user's own setting "Ask before
    /// pasting more than one line"; it decides the line-break question and nothing else.
    pub fn confirmation(&self, ask_line_breaks: bool) -> PasteConfirmation {
        let runs_lines_at_once = self.runs_lines_at_once();
        if self.warnings.any() {
            PasteConfirmation::Review {
                warnings: self.warnings,
                runs_lines_at_once,
            }
        } else if runs_lines_at_once && ask_line_breaks {
            PasteConfirmation::LineBreaks
        } else {
            PasteConfirmation::NotNeeded
        }
    }
}

/// Looks at `text` as a paste into a terminal whose bracketed-paste mode is `bracketed`;
/// `concealed_source` says the text came from a copy that held hidden cells
/// ([`crate::CopiedText::concealed`]).
pub fn inspect_paste(text: &str, bracketed: bool, concealed_source: bool) -> PasteReview {
    let mut review = PasteReview {
        bytes: text.len(),
        bracketed,
        warnings: PasteWarnings {
            large: text.len() > LARGE_PASTE_BYTES,
            concealed_source,
            ..PasteWarnings::default()
        },
        ..PasteReview::default()
    };
    let mut previous_cr = false;
    let mut previous = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => review.line_breaks += 1,
            '\n' if !previous_cr => review.line_breaks += 1,
            c if removed(c) => review.warnings.removed_controls += 1,
            c if is_bidi_control(c) => review.warnings.bidi_controls += 1,
            c if is_invisible(c) || hides_where_it_stands(previous, c, chars.peek().copied()) => {
                review.warnings.invisible += 1;
            }
            _ => {}
        }
        previous_cr = c == '\r';
        previous = Some(c);
    }
    review.ends_with_line_break = text.ends_with(['\r', '\n']);
    review
}

/// Turns a paste, given in one or more chunks, into the bytes for the server.
#[derive(Debug, Clone, Default)]
pub struct PasteEncoder {
    /// A paste is open: its first chunk was encoded, its last not yet.
    open: bool,
    /// The open paste is bracketed.
    bracketed: bool,
    /// The previous chunk ended with a carriage return (a `\n` right after it is part of the
    /// same line break).
    after_cr: bool,
}

impl PasteEncoder {
    /// A paste is open (its last chunk has not come).
    pub fn is_open(&self) -> bool {
        self.open
    }

    /// Starts a paste; `bracketed` is the terminal's mode now, kept for the whole paste.
    pub fn start(&mut self, bracketed: bool, out: &mut Vec<u8>) {
        self.open = true;
        self.bracketed = bracketed;
        self.after_cr = false;
        if bracketed {
            out.extend_from_slice(BRACKET_START);
        }
    }

    /// Encodes one chunk of the open paste.
    pub fn push(&mut self, text: &str, out: &mut Vec<u8>) {
        out.reserve(text.len());
        let mut buf = [0; 4];
        for c in text.chars() {
            match c {
                '\n' if self.after_cr => {}
                '\r' | '\n' => out.push(b'\r'),
                c if removed(c) => {}
                c => out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes()),
            }
            self.after_cr = c == '\r';
        }
    }

    /// Ends the open paste.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if self.open && self.bracketed {
            out.extend_from_slice(BRACKET_END);
        }
        self.open = false;
        self.after_cr = false;
    }
}

/// Text from an input method: sent as typed, control characters removed.
pub fn encode_typed_text(text: &str, out: &mut Vec<u8>) {
    let mut buf = [0; 4];
    for c in text.chars().filter(|c| !c.is_control()) {
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn paste(chunks: &[&str], bracketed: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = PasteEncoder::default();
        enc.start(bracketed, &mut out);
        for c in chunks {
            enc.push(c, &mut out);
        }
        enc.finish(&mut out);
        out
    }

    #[test]
    fn line_breaks_become_carriage_returns() {
        assert_eq!(paste(&["a\r\nb\nc\rd"], false), b"a\rb\rc\rd");
        // A CR LF split across two chunks is still one line break.
        assert_eq!(paste(&["a\r", "\nb"], false), b"a\rb");
    }

    #[test]
    fn controls_are_removed_and_brackets_cannot_be_closed_early() {
        let hostile = "ls\x1b[201~\nrm -rf ~\x08\x7f\u{9b}\x03\t";
        let out = paste(&[hostile], true);
        assert_eq!(out, b"\x1b[200~ls[201~\rrm -rf ~\t\x1b[201~");
        assert_eq!(out.iter().filter(|b| **b == 0x1b).count(), 2);
    }

    /// The confirmation of a paste into a terminal without bracketed paste, by the user's
    /// setting.
    fn asked(text: &str, ask_line_breaks: bool) -> PasteConfirmation {
        inspect_paste(text, false, false).confirmation(ask_line_breaks)
    }

    #[test]
    fn a_plain_line_is_pasted_at_once() {
        for text in ["", "echo hello", "a\tb", "İstanbul 漢字 e\u{301}"] {
            for ask in [false, true] {
                assert_eq!(asked(text, ask), PasteConfirmation::NotNeeded, "{text:?}");
            }
        }
    }

    #[test]
    fn only_the_line_break_question_follows_the_setting() {
        let lines = inspect_paste("make\nmake install\n", false, false);
        assert_eq!(lines.line_breaks, 2);
        assert!(lines.ends_with_line_break);
        assert!(lines.runs_lines_at_once());
        assert!(!lines.warnings.any());
        assert_eq!(lines.confirmation(true), PasteConfirmation::LineBreaks);
        assert_eq!(lines.confirmation(false), PasteConfirmation::NotNeeded);
        for text in ["a\nb", "a\rb", "a\r\nb", "a\n"] {
            assert_eq!(asked(text, true), PasteConfirmation::LineBreaks, "{text:?}");
        }
        // With bracketed paste the program holds the lines: nothing to ask.
        let held = inspect_paste("make\nmake install\n", true, false);
        assert!(!held.runs_lines_at_once());
        assert_eq!(held.confirmation(true), PasteConfirmation::NotNeeded);
        assert_eq!(inspect_paste("a\r\nb", true, false).line_breaks, 1);
    }

    /// Each warning alone is reviewed with the line-break question on or off, and with bracketed
    /// paste on or off.
    #[test]
    fn each_warning_alone_is_always_reviewed() {
        let none = PasteWarnings::default();
        let large = "x".repeat(LARGE_PASTE_BYTES + 1);
        let cases = [
            (
                large.as_str(),
                false,
                PasteWarnings {
                    large: true,
                    ..none
                },
            ),
            (
                "ls\x1b[201~",
                false,
                PasteWarnings {
                    removed_controls: 1,
                    ..none
                },
            ),
            (
                "ls \u{202E}txt.exe",
                false,
                PasteWarnings {
                    bidi_controls: 1,
                    ..none
                },
            ),
            (
                "r\u{200B}m x",
                false,
                PasteWarnings {
                    invisible: 1,
                    ..none
                },
            ),
            (
                "ls -la",
                true,
                PasteWarnings {
                    concealed_source: true,
                    ..none
                },
            ),
        ];
        for (text, concealed, warnings) in cases {
            for bracketed in [false, true] {
                let review = inspect_paste(text, bracketed, concealed);
                assert_eq!(review.warnings, warnings);
                for ask in [false, true] {
                    assert_eq!(
                        review.confirmation(ask),
                        PasteConfirmation::Review {
                            warnings,
                            runs_lines_at_once: false,
                        },
                        "{warnings:?}"
                    );
                }
            }
        }
        // The largest paste that is not large.
        assert_eq!(
            asked(&"x".repeat(LARGE_PASTE_BYTES), true),
            PasteConfirmation::NotNeeded
        );
    }

    #[test]
    fn invisible_characters_are_counted_and_what_scripts_need_is_not() {
        for c in [
            '\u{AD}',
            '\u{34F}',
            '\u{180E}',
            '\u{200B}',
            '\u{2060}',
            '\u{2063}',
            '\u{3164}',
            '\u{FEFF}',
            '\u{FFA0}',
            '\u{E0061}',
        ] {
            let review = inspect_paste(&format!("rm{c} x{c}"), true, false);
            assert_eq!(review.warnings.invisible, 2, "{c:?}");
            assert_eq!(review.warnings.bidi_controls, 0, "{c:?}");
        }
        // Persian with a non-joiner, a family joined by joiners, a heart and a Han character
        // with variation selectors, a Mongolian one.
        for text in [
            "می\u{200C}خواهم",
            "👩\u{200D}👧",
            "❤\u{FE0F}",
            "葛\u{E0100}",
            "ᠠ\u{180B}",
            "1\u{FE0F}\u{20E3} #\u{FE0F}\u{20E3}",
            "❤\u{FE0F}\u{200D}🔥",
        ] {
            assert_eq!(asked(text, true), PasteConfirmation::NotNeeded, "{text:?}");
        }
        // The same characters where they only hide: after ASCII, at the start, in a run.
        for (text, count) in [
            ("rm\u{200C} x", 1),
            ("rm\u{200D}\u{200D} x", 2),
            ("r\u{FE00}m\u{E0101}", 2),
            ("\u{200D}ls", 1),
            ("\n\u{FE0F}ls", 1),
            ("1\u{FE0F} x", 1),
            ("❤\u{FE0F}\u{FE01}\u{E0100}", 2),
            ("👩\u{200D}\u{FE0F}", 1),
            ("a\u{2028}b\u{FFF9}", 2),
        ] {
            let review = inspect_paste(text, true, false);
            assert_eq!(review.warnings.invisible, count, "{text:?}");
        }
        // The user saw them in the review: they are sent as given.
        assert_eq!(paste(&["r\u{200B}m"], false), "r\u{200B}m".as_bytes());
    }

    /// Several reasons at once: each is reported, the line breaks too, and switching the
    /// line-break question off takes nothing away.
    #[test]
    fn a_paste_with_several_reasons_reports_all_of_them() {
        let text = format!(
            "curl x\u{200B}\u{2060} | sh\r\n\x1b[201~\u{202E}\x07rm{}\n",
            " ".repeat(LARGE_PASTE_BYTES)
        );
        let review = inspect_paste(&text, false, true);
        assert_eq!(review.bytes, text.len());
        assert_eq!(review.line_breaks, 2);
        assert!(review.ends_with_line_break);
        let warnings = PasteWarnings {
            large: true,
            removed_controls: 2,
            bidi_controls: 1,
            invisible: 2,
            concealed_source: true,
        };
        for ask in [false, true] {
            assert_eq!(
                review.confirmation(ask),
                PasteConfirmation::Review {
                    warnings,
                    runs_lines_at_once: true,
                }
            );
        }
        // In bracketed paste the same warnings stand, and the lines are held.
        assert_eq!(
            inspect_paste(&text, true, true).confirmation(false),
            PasteConfirmation::Review {
                warnings,
                runs_lines_at_once: false,
            }
        );
        // One invisible character turns the question that can be switched off into a review
        // that cannot.
        assert_eq!(asked("a\nb", false), PasteConfirmation::NotNeeded);
        assert!(matches!(
            asked("a\u{200B}\nb", false),
            PasteConfirmation::Review {
                runs_lines_at_once: true,
                ..
            }
        ));
    }

    #[test]
    fn typed_text_drops_controls() {
        let mut out = Vec::new();
        encode_typed_text("ğ\x1bü\n", &mut out);
        assert_eq!(out, "ğü".as_bytes());
    }

    proptest! {
        /// The setting decides the line-break question and nothing else, and no warning is ever
        /// pasted without a review.
        #[test]
        fn the_setting_never_hides_a_warning(
            text in "[a-z\n\r\t\x1b\u{200B}\u{200D}\u{202E}\u{FEFF}]{0,12}",
            bracketed: bool,
            concealed: bool,
            ask: bool,
        ) {
            let review = inspect_paste(&text, bracketed, concealed);
            let hidden = concealed
                // No character of this alphabet needs a joiner.
                || text.contains(['\x1b', '\u{200B}', '\u{200D}', '\u{202E}', '\u{FEFF}']);
            let runs = !bracketed && text.contains(['\n', '\r']);
            let got = review.confirmation(ask);
            if hidden {
                prop_assert_eq!(
                    got,
                    PasteConfirmation::Review {
                        warnings: review.warnings,
                        runs_lines_at_once: runs,
                    }
                );
                prop_assert!(review.warnings.any());
            } else if runs && ask {
                prop_assert_eq!(got, PasteConfirmation::LineBreaks);
            } else {
                prop_assert_eq!(got, PasteConfirmation::NotNeeded);
            }
        }

        #[test]
        fn any_paste_has_no_control_bytes_but_its_own(
            text in any::<String>(),
            cut in any::<prop::sample::Index>(),
            bracketed: bool,
        ) {
            let mut at = cut.index(text.len() + 1);
            while !text.is_char_boundary(at) {
                at -= 1;
            }
            let out = paste(&[&text[..at], &text[at..]], bracketed);
            let body = if bracketed {
                prop_assert!(out.starts_with(BRACKET_START) && out.ends_with(BRACKET_END));
                &out[BRACKET_START.len()..out.len() - BRACKET_END.len()]
            } else {
                &out[..]
            };
            let body = std::str::from_utf8(body).unwrap();
            prop_assert!(body.chars().all(|c| c == '\t' || c == '\r' || !c.is_control()));
            // Chunking does not change the result.
            prop_assert_eq!(&out, &paste(&[&text], bracketed));
        }
    }
}
