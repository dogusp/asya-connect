// SPDX-License-Identifier: GPL-3.0-or-later
//
// The few things the window needs from Qt that cxx-qt-lib does not wrap: choosing the platform
// pieces before the application exists, the application's identity, and the bundled fonts.
// Declarations only; the Rust side is `src/bridge/qtglue.rs`.
#pragma once

#include "rust/cxx.h"

#include <cstdint>
#include <memory>

class QGuiApplication;
class QObject;
class QQmlApplicationEngine;

namespace asyaconnect {

// src/bridge/typed.rs.
struct Typed;

// Before QGuiApplication exists, while the process has one thread. Also removes the launcher's
// activation token and startup ID from the environment (read them before).
void prepare_platform();

// The application object, with no command line but the program's name.
std::unique_ptr<QGuiApplication> make_application(rust::Slice<const std::uint8_t> program);

// After QGuiApplication exists, before any window: the application ID (Wayland app_id, the
// X11 WM_CLASS class, the .desktop file name) and the name people and screen readers see.
void set_identity(rust::Str app_id, rust::Str display_name);

// From now on Qt tells of links (macOS), of messages about the lock of the screen (Windows), of what
// the user does in our windows, and of the end of the event loop (src/bridge/native.rs). Once, after
// QGuiApplication exists.
void watch_application();

// Runs the event loop for this long, before there is a window: links for a program that was just started
// come as events on macOS.
void run_events(int milliseconds);

// From now on the system's look is told at every change, and once now (Windows, macOS).
void follow_look();

// The main window as the desktop's dialogs take it, or an empty string.
rust::String main_window_id();

// Registers every bundled font from the Qt resources and makes Ubuntu Sans the default.
// Returns an empty string, or what failed in words.
rust::String load_fonts();

// Creates the main window from the QML module, not shown. False when it did not load.
bool load_main_window(QQmlApplicationEngine &engine);

// The free size of the screen the main window opens on, in logical pixels; 0 when unknown.
double main_window_available_width();
double main_window_available_height();

// Gives the main window its first size and shows it; on X11 sets the launcher's startup ID
// (may be empty) on it before it is mapped.
void show_main_window(int width, int height, rust::Str startup_id);

// Brings the main window to the front for a request (this start's, or a later start's). On
// Wayland the launcher's activation token lets the compositor give it the focus; on X11 the
// startup ID does the same, and `startup_remove` (the whole "remove: ID=…" message, built by the
// core) ends the launcher's startup notification. Empty strings when there is none. Returns why
// a token could not be used, or an empty string.
rust::String activate_main_window(rust::Str activation_token, rust::Str startup_id,
                                  rust::Str startup_remove);

// Closes the main window as its Close button does.
void close_main_window();

// Whether the running Qt is the minor version cpp/qtprivate*.cpp were built for.
bool qt_private_api_matches();

// Makes screen readers get the connection tree's levels (cpp/qtprivate.cpp). Once, after the
// application object exists, before the first window; load_main_window does it.
void install_accessibility();

// Takes the text out of `field`, a text field with a secret in it, and empties the field. `field` may be
// null. False when Qt's copy could not be wiped, as somebody else holds it. On the Qt thread.
bool take_typed(QObject *field, Typed &into);

// Lets `into` read what was typed into `field`, which keeps it. `field` may be null. On the Qt thread.
void read_typed(const QObject *field, Typed &into);

// Whether the same was typed into both fields, which keep it. False when one of them is null. On the Qt
// thread.
bool same_typed(const QObject *field, const QObject *other);

// Lets `into` read the text on the clipboard, which stays there. On the Qt thread.
void read_clipboard(Typed &into);

// Puts `text` on the clipboard (the "Copy the address" of the connection menu). On the Qt thread.
void set_clipboard_text(rust::Str text);

// Ends an X11 startup notification without raising the window (a request Asya Connect ignores still
// stops the launcher's "starting" feedback). Does nothing outside X11.
void end_startup_notification(rust::Str startup_remove);

} // namespace asyaconnect
