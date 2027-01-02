import QtQuick
import QtQuick.Templates as T
import AsyaConnect

// A card in the middle of the window that asks something (DESIGN.md, "Dialogs and cards"). Enter does what
// it is for (`accepted`), Escape leaves it (`rejected`). What doesn't fit the window scrolls, with the
// field that has the focus in view. Dialogs.qml shows it, keeps the focus in it and gives it back.
FocusScope {
    id: dialog

    property string title
    property string text
    property string iconPath
    // The icon's colour: "accent", "warn" or "neg".
    property string tone: "accent"
    property int wide: Theme.dialogWidth
    // What has the focus first; else the first that Tab reaches.
    property Item first: null
    // What is wrong with the whole, under everything.
    property string problem
    default property alias content: inside.data
    property alias leading: start.data
    property alias buttons: end.data
    property real room: parent ? parent.height : implicitHeight
    property real roomWide: parent ? parent.width : implicitWidth

    signal accepted()
    signal rejected()
    // It is about to go, whatever closes it: what it holds elsewhere goes too.
    signal leaving()

    implicitWidth: wide
    implicitHeight: column.implicitHeight + 2 * Theme.dialogPaddingVertical
    width: Math.min(wide, roomWide - 2 * Theme.dialogMargin)
    height: Math.min(implicitHeight, room - 2 * Theme.dialogMargin)

    Accessible.role: Accessible.Dialog
    Accessible.name: title
    Accessible.description: text

    Keys.onPressed: (event) => {
        if (event.modifiers !== Qt.NoModifier && event.modifiers !== Qt.KeypadModifier)
            return
        if (event.key === Qt.Key_Escape)
            dialog.rejected()
        else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
            if (!event.isAutoRepeat)
                dialog.accepted()
        } else
            return
        event.accepted = true
    }

    // Brings what has the focus into view.
    function reveal(item) {
        let inside = item
        while (inside && inside !== column)
            inside = inside.parent
        if (!inside)
            return
        const top = item.mapToItem(column, 0, 0).y
        const edge = Theme.space24
        if (top - edge < scroll.contentY)
            scroll.contentY = Math.max(0, top - edge)
        else if (top + item.height + edge > scroll.contentY + scroll.height)
            scroll.contentY = Math.min(scroll.contentHeight - scroll.height, top + item.height + edge - scroll.height)
    }
    Connections {
        target: dialog.Window.window
        function onActiveFocusItemChanged() {
            const item = dialog.Window.window ? dialog.Window.window.activeFocusItem : null
            if (item && scroll.contentHeight > scroll.height)
                dialog.reveal(item)
        }
    }

    Rectangle {
        anchors.fill: parent
        radius: Theme.dialogRadius
        color: Theme.pane
        border.width: Theme.windowBorder
        border.color: Theme.bstrong
    }

    Flickable {
        id: scroll
        anchors.fill: parent
        anchors.topMargin: Theme.dialogPaddingVertical
        anchors.bottomMargin: Theme.dialogPaddingVertical
        contentHeight: column.implicitHeight
        contentWidth: width
        boundsBehavior: Flickable.StopAtBounds
        // A mouse selects text in a field; the wheel scrolls.
        interactive: contentHeight > height
        // Rings around a control may leave the column.
        clip: interactive
        T.ScrollBar.vertical: ScrollBar { Accessible.name: dialog.title }

        Column {
            id: column
            x: Theme.dialogPaddingHorizontal
            width: scroll.width - 2 * Theme.dialogPaddingHorizontal
            spacing: 0

            Rectangle {
                visible: dialog.iconPath !== ""
                width: Theme.roundIcon
                height: Theme.roundIcon
                radius: width / 2
                color: dialog.tone === "accent" ? Theme.sel : Theme.seli
                Accessible.ignored: true
                Icon {
                    anchors.centerIn: parent
                    size: Theme.iconLarge
                    path: dialog.iconPath
                    color: dialog.tone === "warn" ? Theme.warn : dialog.tone === "neg" ? Theme.neg : Theme.accent
                }
            }
            Item { visible: dialog.iconPath !== ""; width: 1; height: Theme.space16 }
            Label {
                objectName: "dialogTitle"
                width: parent.width
                text: dialog.title
                wrapMode: Text.Wrap
                style: dialog.iconPath !== "" ? Theme.titleL : Theme.titleM
                Accessible.role: Accessible.Heading
            }
            Item { visible: dialog.text !== ""; width: 1; height: Theme.space10 }
            Label {
                objectName: "dialogText"
                width: parent.width
                visible: dialog.text !== ""
                text: dialog.text
                wrapMode: Text.Wrap
                style: Theme.body
                prose: true
                color: Theme.soft
            }
            Item { visible: inside.visibleChildren.length > 0; width: 1; height: Theme.space16 }
            Column {
                id: inside
                width: parent.width
                spacing: Theme.space16
            }
            Item { visible: wrong.visible; width: 1; height: Theme.space16 }
            StateLine {
                id: wrong
                objectName: "dialogProblem"
                width: parent.width
                visible: dialog.problem !== ""
                kind: "error"
                style: Theme.ui
                text: dialog.problem
            }
            Item { width: 1; height: Theme.space24 }
            Item {
                width: parent.width
                // Two rows where one is too narrow for the words.
                readonly property bool together: start.implicitWidth + Theme.space16 + end.implicitWidth <= width
                height: together ? Math.max(start.implicitHeight, end.implicitHeight) : start.implicitHeight + Theme.space8 + end.implicitHeight
                Row {
                    id: start
                    spacing: Theme.space8
                    anchors.left: parent.left
                }
                Row {
                    id: end
                    spacing: Theme.space8
                    anchors { right: parent.right; bottom: parent.bottom }
                }
            }
        }
    }
}
