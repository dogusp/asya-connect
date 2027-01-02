import QtQuick
import AsyaConnect

// Weaker isolation is allowed only after this (board `isolation`). It names what is missing here.
VaultDialog {
    id: dialog

    needsOpen: false
    wide: Theme.dialogWide
    iconPath: Icons.shieldOpen
    tone: "warn"
    title: "Allow weaker isolation?"
    text: Security.allowQuestion
    first: cancel

    Label {
        width: parent.width
        wrapMode: Text.Wrap
        style: Theme.small
        prose: true
        color: Theme.soft
        text: "It counts for every connection on this computer, until you switch it off. Every session will say so."
    }
    buttons: [
        Button {
            id: cancel
            objectName: "cancelButton"
            text: "Cancel"
            onClicked: dialog.rejected()
        },
        Button {
            objectName: "allowButton"
            text: "Allow it"
            onClicked: {
                Security.allowWeaker(true)
                dialog.host.close()
            }
        }
    ]
}
