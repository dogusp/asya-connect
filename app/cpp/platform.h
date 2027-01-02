// SPDX-License-Identifier: GPL-3.0-or-later
//
// What a system does in its own way around the window, one file per system:
// platform_linux.cpp, platform_windows.cpp, platform_macos.cpp. build.rs compiles one of them.
// qtglue.cpp calls these and holds everything that is the same everywhere. On the Qt thread.
#pragma once

class QByteArray;
class QString;
class QWindow;

namespace asyaconnect::platform {

// Before QGuiApplication exists, while the process has one thread.
void prepare();

// After QGuiApplication exists, before any window.
void watchApplication();

// From now on user_input() (bridge/native.rs) is called at each key, button, turn of the wheel and touch
// in one of our windows: what keeps the vault open. Where the system tells it, not for input another
// program made up. Moves of the pointer do not count, nor a key that is held down: a thing lying on the
// keyboard, or a table that shakes, is nobody at work. Once, after QGuiApplication exists.
void watchUse();

// The main window was loaded and is not shown yet.
void watchWindow(QWindow *window);

// From now on look_changed() (bridge/native.rs) is called at every change of the system's look, and
// once now.
void followLook();

// Before the window is shown for the first time. `startupId` may be empty.
void beforeShow(QWindow *window, const QByteArray &startupId);

// Before the window is raised: takes the launcher's leave to do so. Either may be empty. Returns why
// the token could not be used, or an empty string.
QString beforeRaise(QWindow *window, const QByteArray &token, const QByteArray &startupId);

// Ends the launcher's "starting" feedback with the whole message `remove` (may be empty).
void endStartupNotification(QWindow *window, const QByteArray &remove);

// The window as the desktop's dialogs take it (main_window_id in bridge/qtglue.rs).
QString windowId(QWindow *window);

} // namespace asyaconnect::platform
