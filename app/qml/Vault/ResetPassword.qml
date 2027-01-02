import QtQuick
import AsyaConnect

// The password is forgotten (board `vault-password`). A security key that opens the vault can set a new one;
// without one nothing can, which is said plainly.
VaultDialog {
    id: dialog

    readonly property bool can: Vault.keyNames.length > 0
    readonly property string keys: Vault.keyNames.length === 1 ? Vault.keyNames[0] + " opens" : "Your security keys open"

    keyAction: "resetPassword"
    title: can ? "Set a new vault password" : "A forgotten password can't be replaced"
    text: can ? keys + " the vault, so a new password can be set with it. The forgotten one then opens nothing any more, but older copies."
              : "Only a security key that opens the vault could set a new one, and you have none. Changing the password, exporting and adding a key all ask for the old one."
    first: can ? fresh.field : closeButton
    problem: fresh.error === "" ? problemText : ""

    onAccepted: {
        if (!can) {
            host.close()
            return
        }
        if (busy || !fresh.ready)
            return
        host.removedKey = ""
        ask(Vault.resetPasswordWithSecurityKey(fresh.field))
    }
    onEnded: (action, kind) => {
        if (kind !== "")
            return
        Tree.tellUser(Security.doneText(action, ""), "", "")
        host.close()
    }

    NewPassword {
        id: fresh
        width: parent.width
        visible: dialog.can
        enabled: !dialog.busy
        error: dialog.wrong(["emptyPassword", "passwordTooShort", "notText"])
    }
    Note {
        width: parent.width
        visible: !dialog.can
        text: "The vault still opens on this computer. Write down what you need from it while it does, then start a new vault."
    }
    buttons: [
        Button {
            objectName: "cancelButton"
            visible: dialog.can
            text: "Cancel"
            onClicked: dialog.rejected()
        },
        Button {
            objectName: "continueButton"
            visible: dialog.can
            kind: "accent"
            key: "Enter"
            text: "Continue"
            enabled: dialog.busy || fresh.ready
            waiting: dialog.busy
            onClicked: dialog.accepted()
        },
        Button {
            id: closeButton
            objectName: "closeButton"
            visible: !dialog.can
            kind: "accent"
            text: "Close"
            onClicked: dialog.host.close()
        }
    ]
}
