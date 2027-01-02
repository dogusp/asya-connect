import QtQuick
import QtQuick.Templates as T
import AsyaConnect

// What everything that is pressed has in common: a click, Space (when it is let go), Enter and Return
// press it. It takes the focus from the keyboard only, so that a click leaves it where the user works.
// As IconButton, it is a Control and no AbstractButton: whether something is on is the core's.
T.Control {
    id: control

    property string text
    readonly property bool down: tap.pressed || spaceHeld
    property bool spaceHeld: false
    // While what it began goes on: it keeps the focus and its look, and does nothing.
    property bool waiting: false

    signal clicked()

    function click() {
        if (control.enabled && !control.waiting)
            control.clicked()
    }

    padding: 0
    hoverEnabled: true
    focusPolicy: Qt.TabFocus

    Accessible.role: Accessible.Button
    Accessible.name: text
    Accessible.focusable: true
    Accessible.onPressAction: control.click()

    Keys.onPressed: (event) => {
        if (event.modifiers !== Qt.NoModifier && event.modifiers !== Qt.KeypadModifier)
            return
        if (event.key === Qt.Key_Space) {
            if (!event.isAutoRepeat)
                control.spaceHeld = true
            event.accepted = true
        } else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
            if (!event.isAutoRepeat)
                control.click()
            event.accepted = true
        }
    }
    Keys.onReleased: (event) => {
        if (event.key === Qt.Key_Space && !event.isAutoRepeat && control.spaceHeld) {
            control.spaceHeld = false
            control.click()
            event.accepted = true
        }
    }
    onActiveFocusChanged: if (!activeFocus) control.spaceHeld = false

    // On an item of its own: Control takes every press that reaches it.
    Item {
        anchors.fill: parent
        TapHandler {
            id: tap
            acceptedButtons: Qt.LeftButton
            gesturePolicy: TapHandler.WithinBounds
            onTapped: control.click()
        }
    }
}
