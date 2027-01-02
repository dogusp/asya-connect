import QtQuick
import AsyaConnect

// A change is in the open vault and not surely in its file (board `vault-copies`). Later puts it away; the
// status bar says it until it is saved.
VaultDialog {
    id: dialog

    readonly property list<string> words: Security.notSaved(host.lastAction, host.lastProblem)

    byVault: true
    wide: Theme.dialogWide
    title: words[0]
    text: words[1]
    first: again
    problem: problemText

    onAccepted: if (!busy) ask(Vault.save())
    onEnded: (action, kind) => { if (kind === "" && !Vault.unsaved) host.close() }

    buttons: [
        Button {
            text: "Later"
            onClicked: dialog.host.close()
        },
        Button {
            id: again
            objectName: "saveAgainButton"
            kind: "accent"
            key: "Enter"
            text: dialog.busy ? "Saving…" : "Save again"
            waiting: dialog.busy
            onClicked: dialog.accepted()
        }
    ]
}
