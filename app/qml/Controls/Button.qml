import QtQuick
import AsyaConnect

// A button with words (DESIGN.md, "Buttons and inputs"). `kind` is "" for a plain edge, "accent" for what
// the dialog is for, "neg" for what can't be undone, and "flat" for the quiet one at the start of a row.
// `key` shows the key that presses it ("Enter"), which its dialog reads.
Pressable {
    id: control

    property string kind
    property string key
    property string iconPath
    property bool small: false

    implicitWidth: content.implicitWidth + 2 * Theme.controlPadding
    implicitHeight: small ? Theme.smallButtonHeight : Theme.controlHeight
    Accessible.description: key

    readonly property color ink: !enabled ? Theme.faint
                               : kind === "accent" ? Theme.on
                               : down ? Theme.text
                               : kind === "neg" ? Theme.neg
                               : kind === "flat" && !hovered ? Theme.soft
                               : Theme.text

    background: Rectangle {
        radius: Theme.controlRadius
        color: !control.enabled ? Theme.transparent
             : control.kind === "accent" ? Theme.accent
             : control.down ? Theme.border
             : control.hovered ? Theme.seli
             : Theme.transparent
        border.width: control.kind === "flat" ? 0 : Theme.inputEdge
        // The edge of an accent button answers the pointer: its colour has no second shade.
        border.color: !control.enabled ? Theme.border
                    : control.kind === "accent" ? (control.hovered || control.down ? Theme.text : Theme.accent)
                    : Theme.bstrong
    }

    contentItem: Item {
        implicitWidth: content.implicitWidth
        Row {
            id: content
            anchors.centerIn: parent
            spacing: Theme.space8
            Icon {
                anchors.verticalCenter: parent.verticalCenter
                visible: control.iconPath !== ""
                path: control.iconPath
                color: control.ink
            }
            Label {
                anchors.verticalCenter: parent.verticalCenter
                Accessible.ignored: true
                text: control.text
                style: Theme.uiStrong
                color: control.ink
            }
            KeyCap {
                anchors.verticalCenter: parent.verticalCenter
                visible: control.key !== ""
                text: control.key
                ink: control.kind === "accent" || !control.enabled ? control.ink : Theme.muted
                edge: control.kind === "accent" || !control.enabled ? control.ink : Theme.bstrong
            }
        }
    }

    // Around an accent button, whose own edge has the ring's colour.
    FocusRing {
        objectName: "focusRing"
        anchors.margins: control.kind === "accent" ? -(Theme.space4) : 0
        radius: Theme.controlRadius + (control.kind === "accent" ? Theme.space4 : 0)
        visible: control.visualFocus
    }
}
