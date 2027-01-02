// SPDX-License-Identifier: GPL-3.0-or-later
//
// Windows: the lock of the screen comes as a message to our window, which Qt does not know; and Qt may
// make the native window anew, which then has to ask for these messages again.
#include "platform.h"
#include "systemlook.h"

#include "asya-connect/src/bridge/qtglue.cxx.h"

#include <QtCore/QAbstractNativeEventFilter>
#include <QtCore/QByteArray>
#include <QtCore/QCoreApplication>
#include <QtCore/QEvent>
#include <QtCore/QObject>
#include <QtCore/QString>
#include <QtCore/qt_windows.h>
#include <QtGui/QPlatformSurfaceEvent>
#include <QtGui/QWindow>

#include <cstddef>
#include <cstdint>

namespace asyaconnect::platform {

namespace {

// Passes the one kind of message on that says whether the screen is locked. Everything goes on to Qt.
class SessionMessages : public QAbstractNativeEventFilter
{
public:
    bool nativeEventFilter(const QByteArray &eventType, void *message, qintptr *) override
    {
        // Qt shows a posted message twice: when it takes it from the queue
        // ("windows_dispatcher_MSG") and when it reaches the window. Once is enough.
        if (eventType == "windows_generic_MSG") {
            const MSG *msg = static_cast<const MSG *>(message);
            if (msg->message == WM_WTSSESSION_CHANGE)
                window_message(std::uint32_t(msg->message), std::size_t(msg->wParam));
        }
        return false;
    }
};

// Tells of every native window Qt makes for the main window.
class NativeWindows : public QObject
{
public:
    using QObject::QObject;

    bool eventFilter(QObject *watched, QEvent *event) override
    {
        if (event->type() == QEvent::PlatformSurface
            && static_cast<QPlatformSurfaceEvent *>(event)->surfaceEventType()
                    == QPlatformSurfaceEvent::SurfaceCreated) {
            if (auto *window = qobject_cast<QWindow *>(watched))
                native_window_made(std::ptrdiff_t(window->winId()));
        }
        return QObject::eventFilter(watched, event);
    }
};

// Whether this message is a key, a button, the wheel or a finger of the user's.
bool isInput(const MSG &msg)
{
    switch (msg.message) {
    case WM_KEYDOWN:
    case WM_SYSKEYDOWN:
        // Bit 30: the key was down before, so it is held.
        return (msg.lParam & (LPARAM(1) << 30)) == 0;
    case WM_LBUTTONDOWN:
    case WM_RBUTTONDOWN:
    case WM_MBUTTONDOWN:
    case WM_XBUTTONDOWN:
    case WM_NCLBUTTONDOWN:
    case WM_NCRBUTTONDOWN:
    case WM_MOUSEWHEEL:
    case WM_MOUSEHWHEEL:
    case WM_POINTERDOWN:
    case WM_NCPOINTERDOWN:
    case WM_POINTERWHEEL:
    case WM_POINTERHWHEEL:
    case WM_TOUCH:
        return true;
    default:
        return false;
    }
}

// Passes on that the user did something. Windows says where the message that is being dealt with comes
// from: `IMO_HARDWARE` is a device, or a program that Windows trusts with other programs' windows, as its
// screen keyboard. What another program sent (SendInput) or posted does not count. It has to be asked
// here: Qt deals with its own events later, when Windows does not know any more.
class Use : public QAbstractNativeEventFilter
{
public:
    bool nativeEventFilter(const QByteArray &eventType, void *message, qintptr *) override
    {
        if (eventType == "windows_generic_MSG" && isInput(*static_cast<const MSG *>(message))) {
            INPUT_MESSAGE_SOURCE source = {};
            if (GetCurrentInputMessageSource(&source) && source.originId == IMO_HARDWARE)
                user_input();
        }
        return false;
    }
};

} // namespace

void prepare()
{
    // Qt's own way with Windows is what is wanted: its theme tells light from dark, and its dialogs
    // are not used. Nothing of a launcher comes through the environment here.
}

void watchApplication()
{
    // It lives as long as the process; the application takes it off its list when it ends.
    static SessionMessages messages;
    QCoreApplication::instance()->installNativeEventFilter(&messages);
}

void watchUse()
{
    // As above.
    static Use use;
    QCoreApplication::instance()->installNativeEventFilter(&use);
}

void watchWindow(QWindow *window)
{
    window->installEventFilter(new NativeWindows(window));
}

void followLook()
{
    followQtsLook();
}

void beforeShow(QWindow *, const QByteArray &) { }

QString beforeRaise(QWindow *, const QByteArray &, const QByteArray &)
{
    // The start that asks gives this process the right to come to the front itself
    // (AllowSetForegroundWindow, in the platform crate).
    return QString();
}

void endStartupNotification(QWindow *, const QByteArray &) { }

QString windowId(QWindow *window)
{
    return window->handle() ? QStringLiteral("windows:%1").arg(qintptr(window->winId()))
                            : QString();
}

} // namespace asyaconnect::platform
