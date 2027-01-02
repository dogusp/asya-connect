// SPDX-License-Identifier: GPL-3.0-or-later
//
// Linux, on Wayland and on X11: nothing of one desktop, the launcher's tokens, and the window's name for
// the portals.
#include "platform.h"
#include "qtprivate.h"
#include "qtprivate_wayland.h"

#include "asya-connect/src/bridge/qtglue.cxx.h"

#include <QtCore/QByteArray>
#include <QtCore/QEvent>
#include <QtCore/QObject>
#include <QtCore/QString>
#include <QtGui/QGuiApplication>
#include <QtGui/QInputMethodEvent>
#include <QtGui/QKeyEvent>
#include <QtGui/QWindow>
#include <QtGui/qguiapplication_platform.h>
#include <QtGui/qtguiglobal.h>
#include <QtQuick/QQuickWindow>

// X11 is optional in a Qt build; Wayland is not (Asya Connect is Wayland first). build.rs links
// libxcb only when this Qt has X11 support.
#if QT_CONFIG(xcb)
#include <xcb/xcb.h>
#endif
#if !QT_CONFIG(wayland)
#error "Asya Connect needs a Qt built with Wayland support"
#endif

#include <cstdlib>
#include <cstring>

namespace asyaconnect::platform {

namespace {

bool onWayland()
{
    return qGuiApp && qGuiApp->nativeInterface<QNativeInterface::QWaylandApplication>();
}

#if QT_CONFIG(xcb)
xcb_connection_t *x11Connection()
{
    auto *x11 = qGuiApp ? qGuiApp->nativeInterface<QNativeInterface::QX11Application>() : nullptr;
    return x11 ? x11->connection() : nullptr;
}

xcb_atom_t internAtom(xcb_connection_t *connection, const char *name)
{
    const xcb_intern_atom_cookie_t cookie =
            xcb_intern_atom(connection, 0, uint16_t(qstrlen(name)), name);
    xcb_intern_atom_reply_t *reply = xcb_intern_atom_reply(connection, cookie, nullptr);
    const xcb_atom_t atom = reply ? reply->atom : xcb_atom_t(XCB_ATOM_NONE);
    free(reply);
    return atom;
}

// The freedesktop Startup Notification protocol, X11 part: the message, with its terminating
// NUL, in 20-byte ClientMessages to the root window, the first of type _NET_STARTUP_INFO_BEGIN
// and the rest _NET_STARTUP_INFO, from a window of ours that lives until the last one is sent.
void sendStartupMessage(xcb_connection_t *connection, xcb_window_t from, const QByteArray &message)
{
    const xcb_screen_t *screen = xcb_setup_roots_iterator(xcb_get_setup(connection)).data;
    if (!screen || from == XCB_WINDOW_NONE)
        return;
    const xcb_atom_t begin = internAtom(connection, "_NET_STARTUP_INFO_BEGIN");
    const xcb_atom_t more = internAtom(connection, "_NET_STARTUP_INFO");
    if (begin == XCB_ATOM_NONE || more == XCB_ATOM_NONE)
        return;
    const QByteArray data = message + '\0';
    for (qsizetype sent = 0; sent < data.size(); sent += 20) {
        xcb_client_message_event_t event{};
        event.response_type = XCB_CLIENT_MESSAGE;
        event.format = 8;
        event.window = from;
        event.type = sent == 0 ? begin : more;
        memcpy(event.data.data8, data.constData() + sent, size_t(qMin<qsizetype>(20, data.size() - sent)));
        xcb_send_event(connection, 0, screen->root, XCB_EVENT_MASK_PROPERTY_CHANGE,
                       reinterpret_cast<const char *>(&event));
    }
    xcb_flush(connection);
}

// Sets _NET_STARTUP_ID on the window, as the launcher's own process would have: its timestamp
// lets the window manager give the window the focus despite focus-stealing prevention.
void setStartupId(xcb_connection_t *connection, QWindow *window, const QByteArray &id)
{
    const xcb_atom_t property = internAtom(connection, "_NET_STARTUP_ID");
    const xcb_atom_t utf8 = internAtom(connection, "UTF8_STRING");
    if (property == XCB_ATOM_NONE || utf8 == XCB_ATOM_NONE)
        return;
    // winId() creates the platform window if needed, without mapping it.
    xcb_change_property(connection, XCB_PROP_MODE_REPLACE, xcb_window_t(window->winId()),
                        property, utf8, 8, uint32_t(id.size()), id.constData());
    xcb_flush(connection);
}
#endif

} // namespace

void prepare()
{
    // The same product on every desktop: no desktop's platform theme in the process. A
    // desktop-settings-aware application gets the desktop's theme plugin (on Plasma,
    // KDEPlasmaPlatformTheme6 and with it 27 KDE Frameworks libraries; research/m0/toolkit/qt,
    // RESULTS.md). Not aware, and with no theme named in the environment, Qt keeps its generic
    // Unix theme, which loads no plugin. Light or dark comes from the Settings portal through
    // the core instead (ARCHITECTURE section 6).
    QGuiApplication::setDesktopSettingsAware(false);
    qunsetenv("QT_QPA_PLATFORMTHEME");
    // The launcher's tokens are for this start only (the core has read them: it raises the
    // window with them itself). Kept in the environment they would reach every process Asya Connect
    // starts, and Qt would use them on its own.
    qunsetenv("XDG_ACTIVATION_TOKEN");
    qunsetenv("DESKTOP_STARTUP_ID");
    // Text input on Wayland through the standard text-input-v3 on every compositor. Qt 6.12
    // prefers KDE's unofficial v2 when the compositor offers it (qwaylanddisplay.cpp,
    // checkTextInputProtocol), so KWin and GNOME would differ; this is Qt's documented switch.
    qputenv("QT_WAYLAND_TEXT_INPUT_PROTOCOL", "zwp_text_input_v3");
    // The window draws its own rounded corners (docs/DESIGN.md, "Window"), so its surface needs
    // an alpha channel. Must be set before the first window exists.
    QQuickWindow::setDefaultAlphaBuffer(true);
}

void watchApplication() { }

namespace {

// Hears what the window system sends our windows. That another program made it up cannot be told here:
// on X11 XTest's input looks like the hardware's, and every program of the session can send it. On Wayland
// only the compositor sends input, for a program only with its leave.
class Use : public QObject
{
public:
    using QObject::QObject;

    bool eventFilter(QObject *watched, QEvent *event) override
    {
        // An input method or a screen keyboard takes the keys and sends text, which Qt's plugin passes on
        // itself. Nothing else here makes such an event; an empty one only ends a composition.
        if (event->type() == QEvent::InputMethod) {
            const auto *text = static_cast<QInputMethodEvent *>(event);
            if (!text->commitString().isEmpty() || !text->preeditString().isEmpty())
                user_input();
        }
        // `spontaneous`: from the window system, and not from this program. Qt passes it on to the items
        // in the window; once is enough.
        if (event->spontaneous() && watched->isWindowType()) {
            switch (event->type()) {
            case QEvent::KeyPress:
                if (!static_cast<QKeyEvent *>(event)->isAutoRepeat())
                    user_input();
                break;
            case QEvent::MouseButtonPress:
            case QEvent::Wheel:
            case QEvent::TouchBegin:
            case QEvent::TabletPress:
                user_input();
                break;
            default:
                break;
            }
        }
        return QObject::eventFilter(watched, event);
    }
};

} // namespace

void watchUse()
{
    qGuiApp->installEventFilter(new Use(qGuiApp));
}

void watchWindow(QWindow *) { }

void followLook()
{
    // Qt was told above not to look at the desktop; the look comes through the core.
}

void beforeShow(QWindow *window, const QByteArray &startupId)
{
#if QT_CONFIG(xcb)
    if (xcb_connection_t *connection = x11Connection(); connection && !startupId.isEmpty())
        setStartupId(connection, window, startupId);
#else
    Q_UNUSED(window);
    Q_UNUSED(startupId);
#endif
}

QString beforeRaise(QWindow *window, const QByteArray &token, const QByteArray &startupId)
{
    beforeShow(window, startupId);
    if (token.isEmpty() || !onWayland())
        return QString();
    if (!qtprivate::runtimeMatches())
        return QStringLiteral("this Qt (%1) is not the one Asya Connect was built for")
                .arg(QString::fromLatin1(qVersion()));
    if (qtprivate::setWaylandActivationToken(window, QString::fromUtf8(token))
        != qtprivate::TokenOutcome::Set)
        return QStringLiteral("the window has no Wayland surface yet");
    return QString();
}

void endStartupNotification(QWindow *window, const QByteArray &remove)
{
#if QT_CONFIG(xcb)
    if (xcb_connection_t *connection = x11Connection(); connection && !remove.isEmpty())
        sendStartupMessage(connection, xcb_window_t(window->winId()), remove);
#else
    Q_UNUSED(window);
    Q_UNUSED(remove);
#endif
}

QString windowId(QWindow *window)
{
#if QT_CONFIG(xcb)
    if (x11Connection())
        return window->handle() ? QStringLiteral("x11:%1").arg(window->winId(), 0, 16)
                                : QString();
#endif
    // A compositor without xdg-foreign gives none: the dialog then opens without belonging to us.
    if (!onWayland() || !qtprivate::runtimeMatches())
        return QString();
    const QString handle = qtprivate::waylandWindowHandle(window);
    return handle.isEmpty() ? QString() : QStringLiteral("wayland:") + handle;
}

} // namespace asyaconnect::platform
