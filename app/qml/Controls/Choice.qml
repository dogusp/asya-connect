pragma ComponentBehavior: Bound
import QtQuick
import AsyaConnect

// One of a list that opens: a field with an arrow. Enter, Space, Down and Alt+Down open it; in it the
// arrows, Enter and Escape are the Menu's. `current` is the core's; `chosen` asks for another.
Pressable {
    id: control

    property list<string> texts
    property int current: 0
    property string name

    signal chosen(int index)

    text: texts[current] ?? ""
    implicitWidth: Theme.paneWidth
    implicitHeight: Theme.fieldHeight

    Accessible.role: Accessible.ComboBox
    Accessible.name: name + ": " + text

    onClicked: open()

    function open() {
        list.width = Math.max(Theme.paneWidth, control.width)
        list.popup(control, 0, control.height + Theme.space4, list.itemAt(control.current))
    }

    Keys.onDownPressed: (event) => {
        if (event.modifiers === Qt.NoModifier || event.modifiers === Qt.AltModifier)
            control.click()
        else
            event.accepted = false
    }

    background: Rectangle {
        radius: Theme.controlRadius
        color: control.down ? Theme.border : control.hovered && control.enabled ? Theme.seli : Theme.transparent
        border.width: Theme.more ? Theme.inputEdgeMore : Theme.inputEdge
        border.color: control.enabled ? Theme.faint : Theme.border
    }

    contentItem: Item {
        Label {
            Accessible.ignored: true
            anchors { left: parent.left; leftMargin: Theme.space12; right: arrow.left; rightMargin: Theme.space8; verticalCenter: parent.verticalCenter }
            text: control.text
            color: control.enabled ? Theme.text : Theme.faint
        }
        Icon {
            id: arrow
            anchors { right: parent.right; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
            path: Icons.down
            color: control.enabled ? Theme.muted : Theme.faint
        }
    }

    Menu {
        id: list
        objectName: "list"
        // Menu takes its items one by one; a Repeater would be one of them.
        Instantiator {
            model: control.texts
            onObjectAdded: (index, item) => list.insertItem(index, item)
            onObjectRemoved: (index, item) => list.removeItem(item)
            MenuItem {
                required property int index
                required property string modelData
                text: modelData
                ticked: index === control.current
                onTriggered: if (index !== control.current) control.chosen(index)
            }
        }
    }

    FocusRing {
        objectName: "focusRing"
        visible: control.visualFocus
    }
}
