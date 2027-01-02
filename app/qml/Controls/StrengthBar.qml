pragma ComponentBehavior: Bound
import QtQuick
import AsyaConnect

// How strong a new password is, as the core says (`Vault.strengthParts`…): four parts, the word, and what
// would make it better.
Column {
    id: bar

    property int parts: 0
    property string word
    property string hint

    spacing: Theme.space6
    visible: word !== ""

    Accessible.role: Accessible.StaticText
    Accessible.name: "Password strength: " + word + (hint !== "" ? ". " + hint : "")
    Accessible.ignored: !visible

    Row {
        spacing: Theme.space10
        Row {
            anchors.verticalCenter: parent.verticalCenter
            spacing: Theme.space4
            Repeater {
                model: 4
                Rectangle {
                    required property int index
                    width: (Theme.strengthWidth - 3 * Theme.space4) / 4
                    height: Theme.strengthHeight
                    radius: height / 2
                    color: index >= bar.parts ? Theme.border : bar.parts > 2 ? Theme.pos : bar.parts === 2 ? Theme.warn : Theme.neg
                }
            }
        }
        Label {
            Accessible.ignored: true
            text: bar.word
            style: Theme.small
            color: Theme.soft
        }
    }
    Label {
        Accessible.ignored: true
        width: bar.width
        visible: bar.hint !== ""
        text: bar.hint
        wrapMode: Text.Wrap
        style: Theme.small
        prose: true
        color: Theme.muted
    }
}
