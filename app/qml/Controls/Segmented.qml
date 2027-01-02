pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Templates as T
import AsyaConnect

// One of a few, side by side. One Tab stop: the arrows, Home and End choose. The chosen one has an edge
// and another background. `current` is the owner's; `chosen` asks for another.
T.Control {
    id: control

    property list<string> texts
    property int current: 0
    property string name

    signal chosen(int index)

    function step(to) {
        if (enabled && to >= 0 && to < texts.length && to !== current)
            chosen(to)
    }

    implicitWidth: Theme.dialogNarrow
    implicitHeight: Theme.fieldHeight
    padding: 0
    focusPolicy: Qt.TabFocus

    Accessible.role: Accessible.PageTabList
    Accessible.name: name
    Accessible.focusable: true
    // Tab stops here once, so what is chosen is said with the group.
    Accessible.description: texts[current] ?? ""

    Keys.onPressed: (event) => {
        if (event.modifiers !== Qt.NoModifier && event.modifiers !== Qt.KeypadModifier)
            return
        const to = event.key === Qt.Key_Left || event.key === Qt.Key_Up ? current - 1
                 : event.key === Qt.Key_Right || event.key === Qt.Key_Down ? current + 1
                 : event.key === Qt.Key_Home ? 0
                 : event.key === Qt.Key_End ? texts.length - 1 : -2
        if (to === -2)
            return
        step(to)
        event.accepted = true
    }

    background: Rectangle {
        radius: Theme.controlRadius
        color: Theme.transparent
        border.width: Theme.inputEdge
        border.color: Theme.faint
    }

    contentItem: Row {
        Repeater {
            model: control.texts
            Rectangle {
                id: part
                required property int index
                required property string modelData
                readonly property bool on: index === control.current

                width: control.width / control.texts.length
                height: control.height
                radius: Theme.controlRadius
                color: on ? Theme.sel : hover.hovered && control.enabled ? Theme.seli : Theme.transparent
                border.width: on ? Theme.outline : 0
                border.color: control.enabled ? Theme.accent : Theme.faint

                Accessible.role: Accessible.PageTab
                Accessible.name: modelData
                Accessible.selectable: true
                Accessible.selected: on
                Accessible.onPressAction: control.step(index)

                HoverHandler { id: hover }
                TapHandler {
                    gesturePolicy: TapHandler.WithinBounds
                    onTapped: control.step(part.index)
                }
                Label {
                    Accessible.ignored: true
                    anchors.centerIn: parent
                    width: Math.min(implicitWidth, parent.width - Theme.space8)
                    text: part.modelData
                    style: part.on ? Theme.uiStrong : Theme.ui
                    color: !control.enabled ? Theme.faint : part.on ? Theme.text : Theme.soft
                }
            }
        }
    }

    FocusRing {
        objectName: "focusRing"
        anchors.margins: -Theme.space4
        visible: control.visualFocus
    }
}
