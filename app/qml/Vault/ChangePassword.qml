import QtQuick
import AsyaConnect

// Another password for the vault (board `settings-states`).
VaultDialog {
    id: dialog

    title: "Change the vault password"
    first: now
    problem: form.error === "" && fresh.error === "" ? problemText : ""

    onAccepted: {
        if (busy || !fresh.ready || now.length === 0)
            return
        host.removedKey = ""
        ask(Vault.changePassword(now, fresh.field))
    }
    onEnded: (action, kind) => {
        if (kind === "") {
            Tree.tellUser(Security.doneText(action, ""), "", "")
            host.close()
        } else
            host.enter(dialog)
    }

    FormField {
        id: form
        width: parent.width
        label: "Password now"
        error: dialog.wrong(["wrongPassword"])
        SecretField {
            id: now
            objectName: "passwordNow"
            width: parent.width
            name: "Password now"
            about: form.about
            invalid: form.error !== ""
            enabled: !dialog.busy
        }
    }
    NewPassword {
        id: fresh
        width: parent.width
        enabled: !dialog.busy
        error: dialog.wrong(["emptyPassword", "passwordTooShort", "notText"])
    }
    Note {
        width: parent.width
        text: "Older copies of the vault keep the old password. Afterwards you can see which, and delete them."
    }
    leading: Button {
        objectName: "forgotButton"
        kind: "flat"
        text: "I forgot it…"
        onClicked: dialog.host.show("resetPassword")
    }
    buttons: [
        Button {
            objectName: "cancelButton"
            text: "Cancel"
            onClicked: dialog.rejected()
        },
        Button {
            objectName: "changeButton"
            kind: "accent"
            key: "Enter"
            text: dialog.busy ? "Encrypting again…" : "Change password"
            enabled: dialog.busy || fresh.ready && now.length > 0
            waiting: dialog.busy
            onClicked: dialog.accepted()
        }
    ]
}
