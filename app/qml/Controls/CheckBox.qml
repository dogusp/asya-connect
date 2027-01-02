import QtQuick
import AsyaConnect

// A check box with its words, and a sentence under them. A click on the words counts too. `checked` is
// what its owner binds it to: a press only asks.
Pressable {
    id: control

    property bool checked: false
    property string hint
    property bool mono: false

    implicitWidth: box.width + Theme.space10 + Math.max(words.implicitWidth, about.visible ? about.implicitWidth : 0)
    implicitHeight: words.height + (about.visible ? about.height : 0)

    Accessible.role: Accessible.CheckBox
    Accessible.checkable: true
    Accessible.checked: checked
    Accessible.description: hint
    Accessible.onToggleAction: control.click()

    contentItem: Item {
        Rectangle {
            id: box
            y: (words.height - height) / 2
            width: Theme.checkBox
            height: Theme.checkBox
            radius: Theme.checkBoxRadius
            color: control.checked && control.enabled ? Theme.accent : Theme.transparent
            border.width: Theme.more ? Theme.inputEdgeMore : Theme.inputEdge
            border.color: !control.enabled ? Theme.border
                        : control.hovered ? Theme.text
                        : control.checked ? Theme.accent : Theme.faint
            Icon {
                anchors.centerIn: parent
                visible: control.checked
                size: Theme.space12
                path: Icons.check
                color: control.enabled ? Theme.on : Theme.faint
            }
            FocusRing {
                objectName: "focusRing"
                anchors.margins: -Theme.space4
                visible: control.visualFocus
            }
        }
        Label {
            id: words
            Accessible.ignored: true
            anchors { left: box.right; leftMargin: Theme.space10; right: parent.right }
            text: control.text
            wrapMode: Text.Wrap
            style: control.mono ? Theme.mono : Theme.ui
            color: control.enabled ? Theme.text : Theme.faint
        }
        Label {
            id: about
            Accessible.ignored: true
            anchors { left: words.left; right: parent.right; top: words.bottom }
            visible: control.hint !== ""
            text: control.hint
            wrapMode: Text.Wrap
            style: Theme.small
            prose: true
            color: Theme.muted
        }
    }
}
