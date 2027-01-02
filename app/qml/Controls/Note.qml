import QtQuick
import AsyaConnect

// Something to know before going on, in a box. `tone` is "info", "warn" or "neg". With a `button` there is
// something to do about it.
Rectangle {
    id: note

    property string tone: "info"
    property alias text: words.text
    property alias button: act.text

    signal clicked()

    implicitWidth: Theme.dialogNarrow
    implicitHeight: Math.max(words.height, act.visible ? act.height : 0) + 2 * Theme.space10
    radius: Theme.cardRadius
    color: Theme.seli
    border.width: Theme.more ? Theme.outline : 0
    border.color: Theme.bstrong

    Accessible.role: Accessible.Note
    Accessible.name: text

    Icon {
        id: sign
        x: Theme.space12
        y: Theme.space10 + (Theme.ui.line - height) / 2
        path: note.tone === "info" ? Icons.info : Icons.tri
        color: note.tone === "info" ? Theme.accent : note.tone === "warn" ? Theme.warn : Theme.neg
    }
    Label {
        id: words
        Accessible.ignored: true
        anchors { left: sign.right; leftMargin: Theme.space10; right: act.visible ? act.left : parent.right; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
        wrapMode: Text.Wrap
        color: Theme.text
    }
    Button {
        id: act
        objectName: "noteButton"
        anchors { right: parent.right; rightMargin: Theme.space10; verticalCenter: parent.verticalCenter }
        visible: text !== ""
        small: true
        onClicked: note.clicked()
    }
}
