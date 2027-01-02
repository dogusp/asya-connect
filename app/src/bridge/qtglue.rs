//! The plain C++ side (`cpp/qtglue.cpp`): what the window needs from Qt that cxx-qt-lib does
//! not wrap, and what Qt tells us that QML cannot. What a system does in its own way is in
//! `cpp/platform_{linux,windows,macos}.cpp`; the one use of Qt's private API is behind it, in
//! `cpp/qtprivate*.cpp`.

/// The C++ functions. cxx declares them `pub` inside this crate-private module, which the
/// `unreachable_pub` lint flags; they are reachable from this crate only.
#[allow(unreachable_pub)]
#[cxx::bridge(namespace = "asyaconnect")]
pub(crate) mod ffi {
    /// The look as Qt knows it from the system.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SystemLook {
        /// Whether the system says light or dark at all.
        pub known: bool,
        /// Whether it says dark.
        pub dark: bool,
        /// Whether the user asked for more contrast, a contrast theme of Windows included.
        pub high_contrast: bool,
    }

    // Called by Qt on its thread. What they do is in `bridge/native.rs`.
    extern "Rust" {
        /// The system changed its look (Windows, macOS).
        fn look_changed(look: SystemLook);

        /// A message to the main window of the kind that says whether the screen is locked
        /// (Windows).
        fn window_message(number: u32, parameter: usize);

        /// Qt made the main window's native window, at first or anew (Windows).
        fn native_window_made(id: isize);

        /// The system wants a link opened (macOS). Untrusted.
        fn link_opened(link: &str);

        /// The event loop is ending. On Windows, when the user signs out, this is the last thing
        /// that is sure to run.
        fn quitting();

        /// A key, a button, the wheel or a finger in one of our windows (`Use` in `cpp/qtglue.cpp`).
        fn user_input();

        /// What was typed into a field.
        type Typed;

        /// Takes the field's text, UTF-16.
        fn put(self: &mut Typed, units: &[u16]);

        /// Whether two texts, UTF-16, are the same.
        fn same_units(one: &[u16], other: &[u16]) -> bool;
    }

    unsafe extern "C++" {
        include!("asya-connect/cpp/qtglue.h");
        /// Qt's QML engine that owns the window.
        #[namespace = ""]
        type QQmlApplicationEngine = cxx_qt_lib::QQmlApplicationEngine;
        include!(<QtGui/QGuiApplication>);
        /// Qt's application object.
        #[namespace = ""]
        type QGuiApplication = cxx_qt_lib::QGuiApplication;
        include!(<QtCore/QObject>);
        /// Any object of Qt's.
        #[namespace = ""]
        type QObject = cxx_qt::QObject;

        /// Takes the text out of `field`, a text field with a secret in it, and empties the field; Qt's
        /// copy is overwritten when nobody else holds it, and false says that somebody did. Nothing is put
        /// into `into` when there is no field. On the Qt thread.
        ///
        /// # Safety
        ///
        /// `field` is null or a living object.
        unsafe fn take_typed(field: *mut QObject, into: &mut Typed) -> bool;

        /// Lets `into` read what was typed into `field`, which keeps it. Nothing is put into `into` when
        /// there is no field. On the Qt thread.
        ///
        /// # Safety
        ///
        /// `field` is null or a living object.
        unsafe fn read_typed(field: *const QObject, into: &mut Typed);

        /// Whether the same was typed into both fields, which keep it. False when one is null. On the Qt
        /// thread.
        ///
        /// # Safety
        ///
        /// Each is null or a living object.
        unsafe fn same_typed(field: *const QObject, other: *const QObject) -> bool;

        /// Chooses the platform pieces. On Linux: no desktop theme, text-input-v3, an alpha channel
        /// for the rounded window; and it removes the launcher's activation token and startup ID
        /// from the environment. Before the application object exists, with one thread, after
        /// the tokens were read.
        fn prepare_platform();

        /// Makes Qt's application object with a command line that has only the program's name, in UTF-8.
        /// Once, on the main thread.
        fn make_application(program: &[u8]) -> UniquePtr<QGuiApplication>;

        /// Sets the application ID and the name people see. After the application object
        /// exists, before any window.
        fn set_identity(app_id: &str, display_name: &str);

        /// From now on Qt tells of links and of the end of the event loop. Once, after the
        /// application object exists.
        fn watch_application();

        /// Runs Qt's event loop for this long, before there is a window.
        fn run_events(milliseconds: i32);

        /// From now on [`look_changed`] is called at every change, and once now. Once, after the
        /// application object exists. On Linux it does nothing: Qt is told there not to look at the
        /// desktop.
        fn follow_look();

        /// The main window as the desktop's dialogs take it: `x11:<hex>`, `wayland:<handle>`,
        /// `windows:<number>` or `macos:main`; empty when it has no such name (yet). On the Qt
        /// thread.
        fn main_window_id() -> String;

        /// Registers the bundled fonts; returns an empty string or what failed.
        fn load_fonts() -> String;

        /// Creates the main window from the `AsyaConnect` QML module, not yet shown; false when it
        /// did not load (Qt has printed why).
        fn load_main_window(engine: Pin<&mut QQmlApplicationEngine>) -> bool;

        /// The free width the main window must fit in, in logical pixels (available geometry:
        /// without panels and docks): its screen's, or the smallest of all screens when there
        /// are several, since the window system picks one. 0 when unknown.
        fn main_window_available_width() -> f64;

        /// The free height, found the same way; 0 when unknown.
        fn main_window_available_height() -> f64;

        /// Gives the main window its first size and shows it. On X11 the launcher's
        /// `startup_id` (empty when there is none) is set on the window before it is mapped,
        /// so the window manager can give it the focus.
        fn show_main_window(width: i32, height: i32, startup_id: &str);

        /// Brings the main window to the front, out of the taskbar too, with the launcher's
        /// activation token (Wayland) or startup ID (X11), and ends the startup notification with
        /// `startup_remove`. Empty
        /// strings when there is none. Returns why the token could not be used, or an empty
        /// string. On the Qt thread.
        fn activate_main_window(
            activation_token: &str,
            startup_id: &str,
            startup_remove: &str,
        ) -> String;

        /// Closes the main window the way its Close button does. On the Qt thread.
        fn close_main_window();

        /// Whether the Qt running now is the minor version `cpp/qtprivate*.cpp` were written
        /// and built for (its private API is not stable across minor versions).
        fn qt_private_api_matches() -> bool;

        /// Lets `into` read the text on the clipboard, which stays there; Qt's copy of it is overwritten when
        /// nobody else holds it. On the Qt thread.
        fn read_clipboard(into: &mut Typed);

        /// Puts `text` on the clipboard. On the Qt thread.
        fn set_clipboard_text(text: &str);

        /// Ends an X11 startup notification with `startup_remove` without raising the window.
        /// On the Qt thread.
        fn end_startup_notification(startup_remove: &str);
    }
}

use super::native::{
    link_opened, look_changed, native_window_made, quitting, user_input, window_message,
};
use super::typed::{Typed, same_units};

#[cfg(test)]
mod tests {
    #[test]
    fn the_private_qt_api_is_the_running_qts() {
        // The build pins Qt's minor version (build.rs, cpp/qtprivate*.cpp) and the dynamic
        // linker refuses another one's private symbols; this checks the Qt actually loaded.
        assert!(super::ffi::qt_private_api_matches());
    }
}
