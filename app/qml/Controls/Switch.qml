import QtQuick
import AsyaConnect

// A switch: what it says holds at once. `text` is its name, `hint` the sentence about it, for a screen
// reader; both are drawn beside it by who places it. The knob's side and a check mark say that it is on,
// not only the colour. `checked` is the core's.
Pressable {
    id: control

    property bool checked: false
    property string hint

    implicitWidth: Theme.switchWidth
    implicitHeight: Theme.switchHeight

    Accessible.role: Accessible.CheckBox
    Accessible.checkable: true
    Accessible.checked: checked
    Accessible.description: hint
    Accessible.onToggleAction: control.click()

    background: Rectangle {
        radius: height / 2
        color: control.checked && control.enabled ? Theme.accent : Theme.transparent
        border.width: Theme.more ? Theme.inputEdgeMore : Theme.inputEdge
        border.color: !control.enabled ? Theme.border
                    : control.hovered ? Theme.text
                    : control.checked ? Theme.accent : Theme.faint
    }

    contentItem: Item {
        Rectangle {
            x: control.checked ? control.width - width - (control.height - height) / 2 : (control.height - height) / 2
            anchors.verticalCenter: parent.verticalCenter
            width: Theme.switchKnob
            height: Theme.switchKnob
            radius: height / 2
            color: !control.enabled ? Theme.faint : control.checked ? Theme.on : Theme.muted
            Icon {
                anchors.centerIn: parent
                visible: control.checked
                size: Theme.space10
                path: Icons.check
                color: control.enabled ? Theme.accent : Theme.pane
            }
        }
    }

    FocusRing {
        objectName: "focusRing"
        anchors.margins: -Theme.space4
        radius: height / 2
        visible: control.visualFocus
    }
}
