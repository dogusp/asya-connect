// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace asyaconnect::platform {

// platform::followLook() where Qt hears of the system's look by itself: Windows and macOS. Not built on
// Linux, where the look comes from the Settings portal through the core.
void followQtsLook();

} // namespace asyaconnect::platform
