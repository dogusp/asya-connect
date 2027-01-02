// SPDX-License-Identifier: GPL-3.0-or-later
//
// macOS: a link for us comes as an event to the application, whether we run already or are started for
// it, and never on the command line.
#include "platform.h"
#include "systemlook.h"

#include "asya-connect/src/bridge/qtglue.cxx.h"

#include <QtCore/QAbstractNativeEventFilter>
#include <QtCore/QByteArray>
#include <QtCore/QCoreApplication>
#include <QtCore/QEvent>
#include <QtCore/QObject>
#include <QtCore/QString>
#include <QtCore/QUrl>
#include <QtGui/QFileOpenEvent>
#include <QtGui/QWindow>

#include <CoreGraphics/CoreGraphics.h>
#include <objc/message.h>
#include <objc/runtime.h>

#include <cstddef>

namespace asyaconnect::platform {

namespace {

// Passes links on, which are checked there (bridge/native.rs). Files are nobody's: we open none.
class Links : public QObject
{
public:
    using QObject::QObject;

    bool eventFilter(QObject *watched, QEvent *event) override
    {
        if (event->type() != QEvent::FileOpen)
            return QObject::eventFilter(watched, event);
        const QUrl url = static_cast<QFileOpenEvent *>(event)->url();
        if (!url.isEmpty() && !url.isLocalFile()) {
            const QByteArray link = url.toEncoded();
            link_opened(rust::Str(link.constData(), std::size_t(link.size())));
        }
        return true;
    }
};

// Asks an Objective-C object for a value without arguments.
template<typename Answer>
Answer ask(void *object, const char *question)
{
    return reinterpret_cast<Answer (*)(void *, SEL)>(objc_msgSend)(object,
                                                                   sel_registerName(question));
}

// Passes on that the user did something. An event another program posted carries the number of that
// program; one of a device carries 0.
class Use : public QAbstractNativeEventFilter
{
public:
    bool nativeEventFilter(const QByteArray &eventType, void *message, qintptr *) override
    {
        if (eventType == "mac_generic_NSEvent" && message && isInput(message)) {
            const auto event = ask<CGEventRef>(message, "CGEvent");
            if (event && CGEventGetIntegerValueField(event, kCGEventSourceUnixProcessID) == 0)
                user_input();
        }
        return false;
    }

private:
    static bool isInput(void *event)
    {
        // The numbers of NSEventType and of CGEventType are the same for these.
        switch (ask<unsigned long>(event, "type")) {
        case kCGEventKeyDown:
            // Held down: nobody presses it again.
            return !ask<BOOL>(event, "isARepeat");
        case kCGEventLeftMouseDown:
        case kCGEventRightMouseDown:
        case kCGEventOtherMouseDown:
        case kCGEventScrollWheel:
            return true;
        default:
            return false;
        }
    }
};

} // namespace

void prepare()
{
    // Qt's own way with macOS is what is wanted: its theme tells light from dark. Nothing of a
    // launcher comes through the environment here.
}

void watchApplication()
{
    auto *application = QCoreApplication::instance();
    application->installEventFilter(new Links(application));
}

void watchUse()
{
    // It lives as long as the process; the application takes it off its list when it ends.
    static Use use;
    QCoreApplication::instance()->installNativeEventFilter(&use);
}

void watchWindow(QWindow *) { }

void followLook()
{
    followQtsLook();
}

void beforeShow(QWindow *, const QByteArray &) { }

QString beforeRaise(QWindow *, const QByteArray &, const QByteArray &)
{
    return QString();
}

void endStartupNotification(QWindow *, const QByteArray &) { }

QString windowId(QWindow *window)
{
    // The system knows which window is the main one; there is no name for it to hand on.
    return window->handle() ? QStringLiteral("macos:main") : QString();
}

} // namespace asyaconnect::platform
