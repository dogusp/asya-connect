//! The tests' own screen (`common/screen.rs`): what the switch means, that a hidden run never
//! takes the place of one that was to be seen, and that a program under test knows no display,
//! bus or folder of the desktop.

mod common;

#[cfg_attr(target_os = "linux", path = "screen/linux.rs")]
#[cfg_attr(not(target_os = "linux"), path = "screen/other.rs")]
mod sys;

use std::ffi::OsStr;

use common::screen::wanted;

#[test]
fn only_one_shows_the_tests_and_anything_odd_is_an_error() {
    assert_eq!(wanted(None), Ok(false));
    assert_eq!(wanted(Some(OsStr::new("1"))), Ok(true));
    for odd in ["", "0", "yes", " 1"] {
        assert!(wanted(Some(OsStr::new(odd))).is_err(), "{odd:?}");
    }
}
