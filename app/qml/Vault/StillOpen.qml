import QtQuick
import AsyaConnect

// After a change of the password, or after a security key was removed: older copies that still open the old
// way (board `vault-copies`).
VaultDialog {
    id: dialog

    readonly property list<string> words: Security.stillOpen(host.removedKey, Vault.oldCopies)

    byVault: true
    wide: Theme.dialogWide
    title: words[0]
    text: words[1]
    first: keep
    problem: problemText

    onRejected: Vault.keepCopies()
    onEnded: (action, kind) => { if (kind === "") host.close() }

    Column {
        width: parent.width
        spacing: Theme.space4
        Repeater {
            model: Security.olderLines(Vault.oldCopies)
            Label {
                required property string modelData
                width: parent.width
                text: modelData
                color: Theme.soft
            }
        }
    }

    leading: Button {
        objectName: "lookButton"
        kind: "flat"
        text: "Look at them…"
        onClicked: {
            Vault.keepCopies()
            dialog.host.show("olderCopies")
        }
    }
    buttons: [
        Button {
            objectName: "deleteButton"
            kind: "neg"
            text: Security.deleteAllText(Vault.oldCopies.length)
            onClicked: dialog.host.show("deleteCopies", { paths: Vault.oldCopies, back: "" })
        },
        Button {
            id: keep
            objectName: "keepButton"
            kind: "accent"
            text: "Keep them"
            onClicked: dialog.rejected()
        }
    ]
}
