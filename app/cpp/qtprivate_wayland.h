// SPDX-License-Identifier: GPL-3.0-or-later
//
// The part of Qt's private API that is Wayland's, on Linux only. See qtprivate.h for how it is pinned.
#pragma once

class QString;
class QWindow;

namespace asyaconnect::qtprivate {

// What became of a Wayland activation token.
enum class TokenOutcome {
    // Handed to the window's xdg-shell surface; the next requestActivate() uses it.
    Set,
    // The window has no shell surface yet (not shown), or is not a Wayland window.
    NoShellSurface,
};

// Hands `token` (from the launcher, xdg_activation_v1) to `window`'s xdg-shell surface, the way
// Qt itself would take XDG_ACTIVATION_TOKEN from the environment, but without writing the
// environment: setenv is not safe while other threads run (the core's, the render thread,
// Wayland's event thread). Only for a window of the Wayland platform, on the Qt thread.
// Qt 6.12's private QtWaylandClient::QWaylandWindow::setXdgActivationToken(const QString &).
TokenOutcome setWaylandActivationToken(QWindow *window, const QString &token);

// The handle of `window` for other programs (xdg-foreign), for a portal's dialog to belong to it; empty
// when the compositor has no such thing or the window is not shown. It is valid while the window is
// shown. Only for a window of the Wayland platform, on the Qt thread.
// Qt 6.12's private QtWaylandClient::QWaylandShellSurface::externWindowHandle().
QString waylandWindowHandle(QWindow *window);

} // namespace asyaconnect::qtprivate
