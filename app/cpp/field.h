// SPDX-License-Identifier: GPL-3.0-or-later
//
// Two more things the window needs from Qt, beside those of cpp/qtglue.h: a text that goes into a field
// without passing through QML, and the user's time zone. The Rust side is `field.rs`.
#pragma once

#include "rust/cxx.h"

#include <QtCore/QDate>
#include <QtCore/QDateTime>
#include <QtCore/QObject>
#include <QtCore/QString>
#include <QtCore/QTime>
#include <QtCore/QVariant>

#include <cstdint>

namespace asyaconnect {

// Puts `text` into `field`, a text field, in place of what is in it. The field's own buffer is the only one
// that is left afterwards, so that take_typed can wipe it. False when there is no such field. On the Qt thread.
inline bool put_typed(QObject *field, rust::Str text)
{
    if (!field)
        return false;
    return field->setProperty("text", QString::fromUtf8(text.data(), qsizetype(text.size())));
}

// The minute that began `seconds` after the Unix epoch, in the user's time zone, as the number yyyymmddhhmm;
// 0 when Qt knows none.
inline std::int64_t local_minute(std::int64_t seconds)
{
    const QDateTime when = QDateTime::fromSecsSinceEpoch(seconds);
    if (!when.isValid())
        return 0;
    const QDate day = when.date();
    const QTime time = when.time();
    if (day.year() < 1 || day.year() > 9999)
        return 0;
    return ((std::int64_t(day.year()) * 100 + day.month()) * 100 + day.day()) * 10000
            + time.hour() * 100 + time.minute();
}

} // namespace asyaconnect
