import QtQuick
import AsyaConnect

// The status bar (DESIGN.md, "Status bar: 28 px"). It shows only what is true now: the
// vault's state, which opens what the vault asks, and the session count. HashiCorp Vault and the sources
// come with those features (M2).
Item {
    id: bar

    signal vaultAsked()

    implicitHeight: Theme.statusBarHeight

    Accessible.role: Accessible.StatusBar
    Accessible.name: "Status"

    Separator {
        id: separator
        anchors { left: parent.left; right: parent.right; top: parent.top }
    }

    Pressable {
        id: vault
        objectName: "vaultStatus"
        anchors { left: parent.left; leftMargin: Theme.space4; top: separator.bottom; bottom: parent.bottom }
        implicitWidth: words.width + 2 * Theme.space8
        visible: text !== ""
        text: Security.vaultStatus(Vault.state, Vault.unsaved)
        // While it is open and saved there is nothing to do here.
        enabled: Vault.state !== "open" || Vault.unsaved
        onClicked: bar.vaultAsked()

        background: Rectangle {
            radius: Theme.controlRadius
            color: vault.down ? Theme.border : vault.hovered && vault.enabled ? Theme.seli : Theme.transparent
        }
        contentItem: Item {
            Row {
                id: words
                anchors { left: parent.left; leftMargin: Theme.space8; verticalCenter: parent.verticalCenter }
                spacing: Theme.space6
                Icon {
                    anchors.verticalCenter: parent.verticalCenter
                    size: Theme.spinner
                    path: Vault.unsaved ? Icons.tri : Vault.state === "open" ? Icons.unlock : Icons.lock
                    color: Vault.unsaved ? Theme.warn : Vault.state === "open" ? Theme.pos : Theme.muted
                }
                Label {
                    Accessible.ignored: true
                    anchors.verticalCenter: parent.verticalCenter
                    style: Theme.small
                    color: Theme.muted
                    text: vault.text
                }
            }
        }
        FocusRing {
            objectName: "focusRing"
            visible: vault.visualFocus
        }
    }

    Label {
        objectName: "sessionsLabel"
        anchors { right: parent.right; rightMargin: Theme.space12 }
        anchors { top: separator.bottom; bottom: parent.bottom }
        style: Theme.small
        color: Theme.muted
        text: Shell.sessionsLabel
    }
}
