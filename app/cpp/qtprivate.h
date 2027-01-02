// SPDX-License-Identifier: GPL-3.0-or-later
//
// The one use of Qt's private API in Asya Connect (ARCHITECTURE section 5), kept to this pair of
// files and qtprivate_wayland.{h,cpp} (Linux only) so that a new Qt version is checked in one place.
// Written against Qt 6.12; build.rs refuses another minor version. On Linux the dynamic linker refuses
// another version's private symbols too (Qt_6.12_PRIVATE_API), and tests/private_api.rs looks at them;
// everywhere runtimeMatches() says so, which qtglue.rs's unit test checks.
#pragma once

namespace asyaconnect::qtprivate {

// Whether the Qt running now has the minor version this file was built against.
bool runtimeMatches();

// Makes screen readers get each connection-tree row's level (TreeRowItem::level, cpp/treerow.h)
// as the AT-SPI "level" attribute, with everything else Qt Quick reports for the row unchanged,
// and the tree's rows in the order they are shown (a list view with the QML property
// `accessibleRowsInOrder: true`, ConnectionPane.qml).
// Installs an accessibility factory (public, QAccessible::installFactory) whose interface is a
// subclass of Qt Quick's own, Qt 6.12's private QAccessibleQuickItem. Once, after the
// application object exists and before any window; later calls do nothing.
void installTreeRowAccessibility();

} // namespace asyaconnect::qtprivate
