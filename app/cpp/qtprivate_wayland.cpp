// SPDX-License-Identifier: GPL-3.0-or-later
//
// Wayland's part of Qt's private API; see qtprivate_wayland.h.
#include "qtprivate_wayland.h"

#include <QtCore/QString>
#include <QtCore/QtGlobal>
#include <QtGui/QWindow>

#include <QtWaylandClient/private/qwaylandshellsurface_p.h>
#include <QtWaylandClient/private/qwaylandwindow_p.h>

// The private API below changes between minor versions of Qt without notice. Check every use
// against the new qwaylandwindow_p.h and qwaylandshellsurface_p.h (and qwaylandxdgshell_p.h for what
// the surface does with the token) before widening this.
#if QT_VERSION < QT_VERSION_CHECK(6, 12, 0) || QT_VERSION >= QT_VERSION_CHECK(6, 13, 0)
#error "cpp/qtprivate_wayland.cpp uses Qt 6.12's private QtWaylandClient API: check it for this Qt"
#endif

namespace asyaconnect::qtprivate {

namespace {

// Checked, not assumed: on the Wayland platform every platform window is a QWaylandWindow,
// but nothing here relies on the caller for that.
QtWaylandClient::QWaylandWindow *waylandWindowOf(QWindow *window)
{
    return window && window->handle()
            ? dynamic_cast<QtWaylandClient::QWaylandWindow *>(window->handle())
            : nullptr;
}

} // namespace

TokenOutcome setWaylandActivationToken(QWindow *window, const QString &token)
{
    auto *waylandWindow = waylandWindowOf(window);
    // Without a shell surface Qt 6.12 drops the token with a warning; say so instead.
    if (!waylandWindow || !waylandWindow->shellSurface())
        return TokenOutcome::NoShellSurface;
    waylandWindow->setXdgActivationToken(token);
    return TokenOutcome::Set;
}

QString waylandWindowHandle(QWindow *window)
{
    auto *waylandWindow = waylandWindowOf(window);
    auto *surface = waylandWindow ? waylandWindow->shellSurface() : nullptr;
    return surface ? surface->externWindowHandle() : QString();
}

} // namespace asyaconnect::qtprivate
