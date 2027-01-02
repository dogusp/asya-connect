import QtQuick
import AsyaConnect

// One row of a card on a page: what it is about, a sentence, and what can be done at its end.
Item {
    id: row

    property string title
    property string text
    property bool first: false
    default property alias content: end.data

    width: parent ? parent.width : implicitWidth
    implicitWidth: Theme.settingsWidth
    implicitHeight: Math.max(Theme.settingsRow, words.height + 2 * Theme.space8)

    Separator {
        visible: !row.first
        anchors { left: parent.left; right: parent.right; leftMargin: Theme.space16; rightMargin: Theme.space16 }
    }
    Column {
        id: words
        anchors { left: parent.left; leftMargin: Theme.space16; right: end.left; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
        Label {
            width: parent.width
            text: row.title
            style: Theme.uiStrong
        }
        Label {
            objectName: "rowText"
            width: parent.width
            visible: text !== ""
            text: row.text
            wrapMode: Text.Wrap
            style: Theme.small
            color: Theme.soft
        }
    }
    Row {
        id: end
        anchors { right: parent.right; rightMargin: Theme.space16; verticalCenter: parent.verticalCenter }
        spacing: Theme.space8
    }
}
