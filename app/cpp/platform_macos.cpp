// SPDX-License-Identifier: GPL-3.0-or-later
//
// macOS: a link for us comes as an event to the application, whether we run already or are started for
// it, and never on the command line.
#include "platform.h"
#include "systemlook.h"

#include "asya-connect/src/bridge/qtglue.cxx.h"

#include <QtCore/QByteArray>
#include <QtCore/QCoreApplication>
#include <QtCore/QEvent>
#include <QtCore/QObject>
#include <QtCore/QString>
#include <QtCore/QUrl>
#include <QtGui/QFileOpenEvent>
#include <QtGui/QWindow>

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
