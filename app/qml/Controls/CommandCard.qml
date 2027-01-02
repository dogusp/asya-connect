import QtQuick
import AsyaConnect

// A command or a path to be copied. Never a secret.
Card {
    id: card

    property alias text: words.text
    property string said: "The command was copied."
    property alias button: copy

    implicitWidth: Theme.dialogNarrow
    implicitHeight: Math.max(words.height, copy.height) + 2 * Theme.space8

    Label {
        id: words
        anchors { left: parent.left; leftMargin: Theme.space12; right: copy.left; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
        wrapMode: Text.WrapAnywhere
        style: Theme.mono
    }
    Button {
        id: copy
        objectName: "copyButton"
        anchors { right: parent.right; rightMargin: Theme.space8; verticalCenter: parent.verticalCenter }
        small: true
        text: "Copy"
        onClicked: {
            Security.copyText(card.text)
            Tree.tellUser(card.said, "", "")
        }
    }
}
