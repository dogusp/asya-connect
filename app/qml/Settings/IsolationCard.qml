pragma ComponentBehavior: Bound
import QtQuick
import AsyaConnect

// How well a session is locked in on this computer (board `isolation`), after Check. What each wall keeps
// out has a check mark or a triangle, and words that say the same.
Card {
    id: card

    signal allowAsked()

    readonly property bool checking: Security.isolation === "checking"

    height: column.height + 2 * Theme.space12

    Column {
        id: column
        anchors { left: parent.left; right: parent.right; top: parent.top; margins: Theme.space12; leftMargin: Theme.space16; rightMargin: Theme.space16 }
        spacing: Theme.space10

        Item {
            width: parent.width
            height: Math.max(words.height, check.height)
            Item {
                id: sign
                width: Theme.iconSize
                height: Theme.iconSize
                anchors.verticalCenter: parent.verticalCenter
                Spinner {
                    anchors.centerIn: parent
                    visible: card.checking
                }
                Icon {
                    visible: !card.checking
                    path: Security.isolation === "full" ? Icons.shieldOk : Security.isolation === "allowed" ? Icons.shieldOpen : Security.isolation === "" ? Icons.info : Icons.tri
                    color: Security.isolation === "full" ? Theme.pos : Security.isolation === "allowed" ? Theme.warn : Security.isolation === "" ? Theme.muted : Theme.neg
                }
            }
            Column {
                id: words
                anchors { left: sign.right; leftMargin: Theme.space12; right: check.left; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
                Label {
                    objectName: "isolationTitle"
                    width: parent.width
                    wrapMode: Text.Wrap
                    style: Theme.uiStrong
                    text: Security.isolationTitle
                    onTextChanged: if (Security.isolation !== "") Accessible.announce(text, Accessible.Polite)
                }
                Label {
                    width: parent.width
                    visible: text !== ""
                    wrapMode: Text.Wrap
                    style: Theme.small
                    prose: true
                    color: Theme.soft
                    text: Security.isolationText
                }
            }
            Button {
                id: check
                objectName: "checkIsolation"
                anchors { right: parent.right; verticalCenter: parent.verticalCenter }
                small: true
                text: Security.isolation === "" || card.checking ? "Check" : "Check again"
                waiting: card.checking
                onClicked: Security.checkIsolation()
            }
        }

        Separator { width: parent.width; visible: walls.count > 0 && !card.checking }
        Column {
            width: parent.width
            visible: !card.checking
            spacing: Theme.space8
            Repeater {
                id: walls
                model: Security.wallWords
                Item {
                    id: wall
                    required property int index
                    required property string modelData
                    readonly property bool stands: Security.wallStands[index] === "yes"
                    width: column.width
                    height: Math.max(says.height, by.height)
                    StateLine {
                        id: says
                        anchors { left: parent.left; right: by.left; rightMargin: Theme.space12 }
                        kind: wall.stands ? "yes" : "no"
                        style: Theme.ui
                        text: wall.modelData
                    }
                    Label {
                        id: by
                        anchors.right: parent.right
                        width: Math.min(implicitWidth, parent.width / 2)
                        horizontalAlignment: Text.AlignRight
                        wrapMode: Text.Wrap
                        style: Theme.small
                        color: Theme.muted
                        text: Security.wallBy[wall.index] ?? ""
                    }
                }
            }
        }
        Label {
            objectName: "isolationDetails"
            width: parent.width
            visible: text !== "" && !card.checking
            wrapMode: Text.Wrap
            style: Theme.small
            prose: true
            color: Theme.muted
            text: Security.isolationDetails
        }
        Note {
            width: parent.width
            visible: text !== "" && !card.checking
            text: Security.isolationNote
        }
        Separator { width: parent.width; visible: allow.visible }
        Item {
            id: allow
            objectName: "allowRow"
            width: parent.width
            height: about.height
            visible: !card.checking && (Security.allowQuestion !== "" || Security.weakerAllowed)
            Switch {
                id: weaker
                objectName: "allowSwitch"
                text: "Allow weaker isolation"
                hint: allowHint.text
                checked: Security.weakerAllowed
                // On asks first; off holds at once.
                onClicked: Security.weakerAllowed ? Security.allowWeaker(false) : card.allowAsked()
            }
            Column {
                id: about
                anchors { left: weaker.right; leftMargin: Theme.space12; right: parent.right }
                Label { Accessible.ignored: true; width: parent.width; text: "Allow weaker isolation" }
                Label {
                    id: allowHint
                    Accessible.ignored: true
                    width: parent.width
                    wrapMode: Text.Wrap
                    style: Theme.small
                    prose: true
                    color: Theme.muted
                    text: Security.weakerAllowed ? "Switched off, no new session starts. Open ones go on." : "Every session then says that it is only partly isolated."
                }
            }
        }
    }
}
