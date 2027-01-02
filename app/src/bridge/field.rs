//! A password that was made up, put into the field where the user sees it, and the user's time zone
//! (`cpp/field.h`). Like what is typed ([`super::typed`]), such a password never becomes a text of QML's.

use std::time::{SystemTime, UNIX_EPOCH};

use asya_connect_core::{SecretBytes, SecretString};
use cxx_qt::QObject;

use crate::view::when::Moment;

/// The C++ functions.
#[allow(unreachable_pub)]
#[cxx::bridge(namespace = "asyaconnect")]
mod ffi {
    unsafe extern "C++" {
        include!("asya-connect/cpp/field.h");
        include!(<QtCore/QObject>);
        /// Any object of Qt's.
        #[namespace = ""]
        type QObject = cxx_qt::QObject;

        /// Puts `text` into `field`, in place of what is in it. False when there is no such field. On the Qt
        /// thread.
        ///
        /// # Safety
        ///
        /// `field` is null or a living object.
        unsafe fn put_typed(field: *mut QObject, text: &str) -> bool;

        /// The minute that began `seconds` after the Unix epoch, in the user's time zone, as `yyyymmddhhmm`.
        fn local_minute(seconds: i64) -> i64;
    }
}

/// Puts `secret` into `field`; whether it is there now.
///
/// # Safety
///
/// `field` is null or a living object of the Qt thread, on which this is called.
pub(super) unsafe fn put(field: *mut QObject, secret: &SecretString) -> bool {
    let bytes = SecretBytes::from_secret_string(secret);
    std::str::from_utf8(bytes.expose_secret())
        // SAFETY: the caller's promise above.
        .is_ok_and(|text| unsafe { ffi::put_typed(field, text) })
}

/// `seconds` after the Unix epoch, here.
pub(super) fn moment(seconds: u64) -> Option<Moment> {
    Moment::of_number(ffi::local_minute(i64::try_from(seconds).ok()?))
}

/// Seconds since the Unix epoch; 0 for a time before it.
pub(super) fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The minute it is.
pub(super) fn now() -> Option<Moment> {
    moment(seconds(SystemTime::now()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever the time zone is, a day later is another day, and no time is refused that a file can have.
    #[test]
    fn qt_knows_the_day() {
        const DAY: u64 = 24 * 60 * 60;
        let now = now().unwrap();
        assert_eq!(now.day(&now), "today");
        let today = seconds(SystemTime::now());
        assert_ne!(moment(today + 2 * DAY).unwrap().day(&now), "today");
        assert!(moment(0).is_some());
        assert_eq!(moment(u64::MAX), None);
    }

    #[test]
    fn nothing_is_put_where_no_field_is() {
        // SAFETY: null is allowed.
        let put = unsafe { put(std::ptr::null_mut(), &SecretString::from("made up")) };
        assert!(!put);
    }
}
