import QtQuick
import AsyaConnect

// Another program put another version in the place of the open vault (board `vault-trouble`). Saving over it
// asks once more when the two open with different things.
VaultDialog {
    id: dialog

    property bool sure: false

    byVault: true
    wide: Theme.dialogWide
    iconPath: Icons.lock
    tone: sure ? "warn" : "neg"
    title: sure ? "The password and security keys of this version will count" : "The vault file was changed by something else"
    text: sure ? Vault.saveOverWarning : "Your last change isn't saved. A sync program may have put an older file there. Whichever you choose, the other version is kept beside it."
    first: cancel
    problem: problemText

    function saveOver() {
        if (Vault.saveOverWarning !== "" && !sure) {
            sure = true
            host.enter(dialog)
        } else if (!busy)
            ask(Vault.saveOver())
    }
    onEnded: (action, kind) => { if (kind === "") host.close() }

    leading: Button {
        objectName: "saveOverButton"
        kind: "neg"
        text: "Save mine over it"
        waiting: dialog.busy
        onClicked: dialog.saveOver()
    }
    buttons: [
        Button {
            id: cancel
            objectName: "cancelButton"
            text: "Cancel"
            onClicked: dialog.sure ? (dialog.sure = false) : dialog.host.close()
        },
        Button {
            objectName: "openOtherButton"
            visible: !dialog.sure
            kind: "accent"
            text: "Open what is there"
            waiting: dialog.busy
            // Locking keeps this version beside the other, which is then the one to be opened.
            onClicked: Vault.lock()
        }
    ]
}
