// SPDX-License-Identifier: GPL-3.0-or-later
#include "qtglue.h"
#include "platform.h"
#include "qtprivate.h"

#include "asya-connect/src/bridge/qtglue.cxx.h"

#include "cxx-qt-lib/qguiapplication.h"

#include <QtCore/QByteArray>
#include <QtCore/QCoreApplication>
#include <QtCore/QEvent>
#include <QtCore/QEventLoop>
#include <QtCore/QObject>
#include <QtCore/QPointer>
#include <QtCore/QSize>
#include <QtCore/QString>
#include <QtCore/QStringList>
#include <QtCore/QTimer>
#include <QtCore/QVariant>
#include <QtGui/QClipboard>
#include <QtGui/QFont>
#include <QtGui/QFontDatabase>
#include <QtGui/QGuiApplication>
#include <QtGui/QInputMethodEvent>
#include <QtGui/QKeyEvent>
#include <QtGui/QScreen>
#include <QtGui/QWindow>
#include <QtQml/QQmlApplicationEngine>

#include <cstddef>
#include <cstdint>

namespace {

// Hears each key, button, turn of the wheel and touch in our windows, which keeps the vault open. Moves of
// the pointer do not count, nor a key that is held down: a thing on the keyboard, or a table that shakes,
// is nobody at work.
//
// Input that another program made counts too, on every system. Screen keyboards, voice control, switches,
// remote control and Screen Sharing work that way, and the vault must not lock under who needs them. macOS
// lets a program do it only with the user's leave; Windows and X11 let every program of the user's, and
// Windows would tell it apart, but not a helper from anything else. A program that wants the vault to stay
// open gains little by it: it can as well read the master password as it is typed.
class Use : public QObject
{
public:
    using QObject::QObject;

    bool eventFilter(QObject *watched, QEvent *event) override
    {
        if (isUse(*watched, *event))
            asyaconnect::user_input();
        return QObject::eventFilter(watched, event);
    }

private:
    static bool isUse(const QObject &watched, const QEvent &event)
    {
        switch (event.type()) {
        // What a key that is a shortcut comes as, and nothing else: it is no KeyPress then.
        case QEvent::ShortcutOverride:
            return !static_cast<const QKeyEvent &>(event).isAutoRepeat();
        // An input method takes the keys and sends text, which Qt passes on as an event of its own. An
        // empty one only ends a composition.
        case QEvent::InputMethod: {
            const auto &text = static_cast<const QInputMethodEvent &>(event);
            return !text.commitString().isEmpty() || !text.preeditString().isEmpty();
        }
        case QEvent::KeyPress:
            return isOfWindow(watched, event)
                    && !static_cast<const QKeyEvent &>(event).isAutoRepeat();
        case QEvent::MouseButtonPress:
        case QEvent::NonClientAreaMouseButtonPress:
        case QEvent::Wheel:
        case QEvent::TouchBegin:
        case QEvent::TabletPress:
            return isOfWindow(watched, event);
        default:
            return false;
        }
    }

    // From the window system, not made in here; and before Qt passes it on to the items in the window, as
    // once is enough.
    static bool isOfWindow(const QObject &watched, const QEvent &event)
    {
        return event.spontaneous() && watched.isWindowType();
    }
};

QString fromRust(rust::Str s)
{
    return QString::fromUtf8(s.data(), qsizetype(s.size()));
}

rust::String toRust(const QString &s)
{
    const QByteArray utf8 = s.toUtf8();
    return rust::String(utf8.constData(), size_t(utf8.size()));
}

// The bundled fonts (app/resources/fonts, compiled in by build.rs under this prefix) and the
// family each must register as.
struct BundledFont
{
    const char *file;
    const char *family;
};
constexpr BundledFont kFonts[] = {
    {"UbuntuSans-Regular.ttf", "Ubuntu Sans"},
    {"UbuntuSans-Medium.ttf", "Ubuntu Sans"},
    {"UbuntuSans-SemiBold.ttf", "Ubuntu Sans"},
    {"UbuntuSansMono-Regular.ttf", "Ubuntu Sans Mono"},
    {"UbuntuSansMono-Medium.ttf", "Ubuntu Sans Mono"},
};
constexpr auto kFontPrefix = ":/asya-connect/resources/fonts/";

QPointer<QWindow> g_mainWindow;

QByteArray bytes(rust::Str s)
{
    return QByteArray(s.data(), qsizetype(s.size()));
}

} // namespace

namespace asyaconnect {

void prepare_platform()
{
    platform::prepare();
}

std::unique_ptr<QGuiApplication> make_application(rust::Slice<const std::uint8_t> program)
{
    // Keeps the arguments for as long as the application object lives, as Qt needs them.
    return rust::cxxqtlib1::qguiapplicationNew({
        QByteArray(reinterpret_cast<const char *>(program.data()), qsizetype(program.size())),
    });
}

void set_identity(rust::Str app_id, rust::Str display_name)
{
    const QString id = fromRust(app_id);
    // Wayland's app_id and the .desktop file the desktop matches the window with.
    QGuiApplication::setDesktopFileName(id);
    // X11's WM_CLASS class is the application name (qxcbintegration.cpp, wmClass), so it is the
    // application ID too (ARCHITECTURE section 6).
    QCoreApplication::setApplicationName(id);
    // What a screen reader announces for the application, and the window title's suffix.
    QGuiApplication::setApplicationDisplayName(fromRust(display_name));
}

void watch_application()
{
    platform::watchApplication();
    qGuiApp->installEventFilter(new Use(qGuiApp));
    // Also when the user signs out of Windows, where Qt emits it as the last thing before the process
    // may be ended.
    QObject::connect(qGuiApp, &QCoreApplication::aboutToQuit, qGuiApp, [] { quitting(); });
}

void run_events(int milliseconds)
{
    QEventLoop loop;
    QTimer::singleShot(milliseconds, &loop, &QEventLoop::quit);
    loop.exec();
}

void follow_look()
{
    platform::followLook();
}

rust::String main_window_id()
{
    return toRust(g_mainWindow ? platform::windowId(g_mainWindow) : QString());
}

rust::String load_fonts()
{
    QStringList failures;
    for (const BundledFont &font : kFonts) {
        const QString path = QString::fromLatin1(kFontPrefix) + QString::fromLatin1(font.file);
        const int id = QFontDatabase::addApplicationFont(path);
        if (id < 0) {
            failures << QStringLiteral("%1 could not be loaded").arg(path);
            continue;
        }
        const QStringList families = QFontDatabase::applicationFontFamilies(id);
        if (!families.contains(QString::fromLatin1(font.family)))
            failures << QStringLiteral("%1 is not %2 but %3")
                            .arg(path, QString::fromLatin1(font.family),
                                 families.join(QStringLiteral(", ")));
    }
    if (failures.isEmpty()) {
        // Every text item sets its own type style from Theme; this only makes sure nothing
        // ever falls back to a system font family.
        QFont base(QStringLiteral("Ubuntu Sans"));
        QGuiApplication::setFont(base);
    }
    return toRust(failures.join(QStringLiteral("; ")));
}

bool load_main_window(QQmlApplicationEngine &engine)
{
    // Before any item exists, so every tree row's accessible carries its level.
    install_accessibility();
    engine.loadFromModule("AsyaConnect", "Main");
    const QList<QObject *> roots = engine.rootObjects();
    if (roots.isEmpty())
        return false;
    g_mainWindow = qobject_cast<QWindow *>(roots.first());
    if (!g_mainWindow)
        return false;
    platform::watchWindow(g_mainWindow);
    return true;
}

// The free area the first window must fit in. The window system places a new window (Wayland
// does not even tell a client where before it is mapped), so with several screens the screen is
// unknown: the window must fit the smallest free width and height of them all.
static QSize availableArea()
{
    const QList<QScreen *> screens = QGuiApplication::screens();
    if (screens.size() <= 1) {
        const QScreen *screen = g_mainWindow ? g_mainWindow->screen() : nullptr;
        return screen ? screen->availableGeometry().size() : QSize();
    }
    QSize smallest = screens.first()->availableGeometry().size();
    for (const QScreen *screen : screens)
        smallest = smallest.boundedTo(screen->availableGeometry().size());
    return smallest;
}

double main_window_available_width()
{
    return qMax(0, availableArea().width());
}

double main_window_available_height()
{
    return qMax(0, availableArea().height());
}

void show_main_window(int width, int height, rust::Str startup_id)
{
    if (!g_mainWindow)
        return;
    g_mainWindow->resize(width, height);
    platform::beforeShow(g_mainWindow, bytes(startup_id));
    g_mainWindow->show();
}

rust::String activate_main_window(rust::Str activation_token, rust::Str startup_id,
                                  rust::Str startup_remove)
{
    if (!g_mainWindow)
        return toRust(QStringLiteral("there is no window"));
    if (!g_mainWindow->isVisible())
        g_mainWindow->show();
    // Out of the taskbar or the Dock. On Wayland nobody tells a window that it is there.
    if (Qt::WindowStates states = g_mainWindow->windowStates(); states & Qt::WindowMinimized)
        g_mainWindow->setWindowStates(states.setFlag(Qt::WindowMinimized, false));
    const QString missed =
            platform::beforeRaise(g_mainWindow, bytes(activation_token), bytes(startup_id));
    g_mainWindow->raise();
    g_mainWindow->requestActivate();
    end_startup_notification(startup_remove);
    return toRust(missed);
}

void end_startup_notification(rust::Str startup_remove)
{
    if (g_mainWindow)
        platform::endStartupNotification(g_mainWindow, bytes(startup_remove));
}

void close_main_window()
{
    if (g_mainWindow)
        g_mainWindow->close();
}

bool qt_private_api_matches()
{
    return qtprivate::runtimeMatches();
}

void install_accessibility()
{
    qtprivate::installTreeRowAccessibility();
}

// Writes zeros over `text`, which nobody needs any more; false when something else holds it too.
static bool wipe(QString &text)
{
    // With somebody else this would copy the text, and change nothing of theirs.
    if (!text.isDetached())
        return text.isEmpty();
    // All of the buffer, before and after the text too: one that became shorter left its rest there.
    // `volatile`, as the compiler sees that nobody reads this any more.
    const auto &buffer = text.data_ptr();
    const qsizetype before = buffer.freeSpaceAtBegin();
    const qsizetype size = before + text.size() + buffer.freeSpaceAtEnd();
    auto *place = reinterpret_cast<volatile char16_t *>(text.data()) - before;
    for (qsizetype i = 0; i < size; ++i)
        place[i] = u'\0';
    return true;
}

bool take_typed(QObject *field, Typed &into)
{
    if (!field)
        return true;
    // The same buffer as the field's own, not a copy of it.
    QString text = field->property("text").toString();
    // Set, not cleared: that also forgets the field's list of what could be undone, which holds the
    // characters one by one. From here on the buffer is ours alone, unless something else kept it.
    field->setProperty("text", QString());
    into.put(rust::Slice<const std::uint16_t>(
            reinterpret_cast<const std::uint16_t *>(text.constData()), std::size_t(text.size())));
    return wipe(text);
}

void read_typed(const QObject *field, Typed &into)
{
    if (!field)
        return;
    // The field's own buffer, not a copy of it: there is nothing to wipe afterwards.
    const QString text = field->property("text").toString();
    into.put(rust::Slice<const std::uint16_t>(
            reinterpret_cast<const std::uint16_t *>(text.constData()), std::size_t(text.size())));
}

bool same_typed(const QObject *field, const QObject *other)
{
    if (!field || !other)
        return false;
    // The fields' own buffers, not copies of them: there is nothing to wipe afterwards.
    const QString one = field->property("text").toString();
    const QString two = other->property("text").toString();
    const auto units = [](const QString &text) {
        return rust::Slice<const std::uint16_t>(
                reinterpret_cast<const std::uint16_t *>(text.constData()),
                std::size_t(text.size()));
    };
    return same_units(units(one), units(two));
}

void read_clipboard(Typed &into)
{
    const QClipboard *clipboard = QGuiApplication::clipboard();
    if (!clipboard)
        return;
    QString text = clipboard->text();
    into.put(rust::Slice<const std::uint16_t>(
            reinterpret_cast<const std::uint16_t *>(text.constData()), std::size_t(text.size())));
    // Somebody else may well hold it: it is on the clipboard.
    wipe(text);
}

void set_clipboard_text(rust::Str text)
{
    if (QClipboard *clipboard = QGuiApplication::clipboard())
        clipboard->setText(fromRust(text));
}

} // namespace asyaconnect
