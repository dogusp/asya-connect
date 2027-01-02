import QtQuick
import AsyaConnect

// The keys of a shortcut, as on a key cap ("Ctrl Z"): DESIGN.md `key` type. Decorative next to
// the control it belongs to, which names the shortcut itself.
Rectangle {
    property alias text: label.text
    property color ink: Theme.muted
    property color edge: Theme.bstrong

    implicitWidth: label.implicitWidth + 2 * Theme.keyCapPadding
    implicitHeight: Theme.keyCapHeight
    radius: Theme.keyCapRadius
    color: Theme.transparent
    border.width: Theme.inputEdge
    border.color: edge
    Accessible.ignored: true

    Label {
        id: label
        Accessible.ignored: true
        anchors.centerIn: parent
        style: Theme.key
        color: parent.ink
    }
}
