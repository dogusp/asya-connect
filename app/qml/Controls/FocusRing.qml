import QtQuick
import AsyaConnect

// The keyboard focus ring: an accent outline on the control's own shape (DESIGN.md,
// principle 11). The control shows it while it has focus from the keyboard.
Rectangle {
    anchors.fill: parent
    radius: Theme.controlRadius
    color: Theme.transparent
    border.width: Theme.more ? Theme.focusRingMore : Theme.focusRing
    border.color: Theme.accent
    Accessible.ignored: true
}
