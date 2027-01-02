import QtQuick
import AsyaConnect

// The vault can't be opened (board `vault-trouble`). Connections and open sessions are not affected.
VaultDialog {
    id: dialog

    // Of an opening that failed; else what is wrong with the vault's file.
    property string kind: Vault.troubleKind
    property string why: Vault.troubleText
    readonly property list<string> words: Security.trouble(kind)
    readonly property bool mayTry: words[2] === "again"

    needsOpen: false
    byVault: true
    wide: Theme.dialogWide
    iconPath: Icons.lock
    title: words[0]
    tone: words[1]
    text: why
    first: command.visible ? command.button : mayTry ? again : goOn

    onAccepted: {
        if (!mayTry) {
            host.close()
            return
        }
        Vault.lookAgain()
        host.close()
        host.lookAgain()
    }

    CommandCard {
        id: command
        width: parent.width
        visible: dialog.kind === "folder" && Security.folderCommand !== ""
        text: Security.folderCommand
    }
    CommandCard {
        width: parent.width
        visible: dialog.kind === "damaged"
        said: "The path was copied."
        text: Security.vaultFile
    }
    Label {
        width: parent.width
        visible: dialog.kind === "damaged"
        wrapMode: Text.Wrap
        color: Theme.soft
        text: "If you have a backup, put it back at this place. Your connections are not affected."
    }
    buttons: [
        Button {
            id: goOn
            objectName: "goOnButton"
            kind: dialog.mayTry ? "" : "accent"
            text: "Go on without the vault"
            onClicked: dialog.host.close()
        },
        Button {
            id: again
            objectName: "againButton"
            visible: dialog.mayTry
            kind: "accent"
            text: "Try again"
            onClicked: dialog.accepted()
        }
    ]
}
