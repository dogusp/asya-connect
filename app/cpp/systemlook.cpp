// SPDX-License-Identifier: GPL-3.0-or-later
#include "systemlook.h"

#include "asya-connect/src/bridge/qtglue.cxx.h"

#include <QtGui/QGuiApplication>
#include <QtGui/QStyleHints>
#include <QtGui/qaccessibilityhints.h>

namespace asyaconnect::platform {

namespace {

void tellLook()
{
    const QStyleHints *hints = QGuiApplication::styleHints();
    const Qt::ColorScheme scheme = hints->colorScheme();
    const QAccessibilityHints *accessibility = hints->accessibility();
    look_changed(SystemLook{
            scheme != Qt::ColorScheme::Unknown,
            scheme == Qt::ColorScheme::Dark,
            accessibility
                    && accessibility->contrastPreference()
                            == Qt::ContrastPreference::HighContrast,
    });
}

} // namespace

void followQtsLook()
{
    const QStyleHints *hints = QGuiApplication::styleHints();
    QObject::connect(hints, &QStyleHints::colorSchemeChanged, qGuiApp, [] { tellLook(); });
    if (const QAccessibilityHints *accessibility = hints->accessibility()) {
        QObject::connect(accessibility, &QAccessibilityHints::contrastPreferenceChanged, qGuiApp,
                         [] { tellLook(); });
    }
    tellLook();
}

} // namespace asyaconnect::platform
