//! The one text that Windows hands a program as its arguments.

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;

const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;
const SPACE: u16 = b' ' as u16;

/// The program's name and its arguments, written so that Microsoft's rules (and Rust's
/// `std::env::args`, which follows them) read the same arguments out of it.
pub(crate) fn command_line(program: &OsStr, arguments: &[OsString]) -> Vec<u16> {
    // The name is read without escapes. A path cannot hold a quote.
    let mut line = vec![QUOTE];
    line.extend(program.encode_wide());
    line.push(QUOTE);
    for argument in arguments {
        line.push(SPACE);
        quote(argument, &mut line);
    }
    line
}

/// Backslashes count only before a quote: there each is doubled, and the quote gets one more.
fn quote(argument: &OsStr, line: &mut Vec<u16>) {
    line.push(QUOTE);
    let mut backslashes = 0;
    for unit in argument.encode_wide() {
        if unit == QUOTE {
            line.extend(std::iter::repeat_n(BACKSLASH, backslashes + 1));
        }
        backslashes = if unit == BACKSLASH {
            backslashes + 1
        } else {
            0
        };
        line.push(unit);
    }
    line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
    line.push(QUOTE);
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    /// The system's own reading.
    fn read(mut line: Vec<u16>) -> Vec<OsString> {
        line.push(0);
        let mut count = 0;
        // SAFETY: a text with its end mark and a place for the number.
        let list = unsafe { CommandLineToArgvW(line.as_ptr(), &mut count) };
        assert!(!list.is_null());
        let arguments = (0..usize::try_from(count).unwrap())
            .map(|index| {
                // SAFETY: the system made `count` pointers to texts that end with a zero.
                let text = unsafe { *list.add(index) };
                let length = (0..)
                    // SAFETY: nothing behind the zero is read.
                    .take_while(|at| unsafe { *text.add(*at) } != 0)
                    .count();
                // SAFETY: these units were just read.
                OsString::from_wide(unsafe { std::slice::from_raw_parts(text, length) })
            })
            .collect();
        // SAFETY: the documentation names this function for it, and it is freed once.
        unsafe { LocalFree(list.cast()) };
        arguments
    }

    fn returns(arguments: &[OsString]) {
        let program = OsStr::new(r"C:\Program Files\asya\worker.exe");
        let mut expected = vec![program.to_owned()];
        expected.extend_from_slice(arguments);
        assert_eq!(read(command_line(program, arguments)), expected);
    }

    #[test]
    fn known_hard_ones_come_back() {
        let hard = [
            "", " ", "\t", "\"", "\\", "\\\\", "\\\"", "a\\", "a b\\", "a\\\\\"b", "\"\"", "--x=\"",
        ];
        returns(&hard.map(OsString::from));
    }

    proptest! {
        #[test]
        fn every_argument_comes_back(arguments in prop::collection::vec("[^\0]{0,12}", 0..6)) {
            returns(&arguments.into_iter().map(OsString::from).collect::<Vec<_>>());
        }

        /// The characters that matter, close together.
        #[test]
        fn quotes_and_backslashes_come_back(
            arguments in prop::collection::vec(r#"[ \t"\\a]{0,10}"#, 0..6),
        ) {
            returns(&arguments.into_iter().map(OsString::from).collect::<Vec<_>>());
        }
    }
}
