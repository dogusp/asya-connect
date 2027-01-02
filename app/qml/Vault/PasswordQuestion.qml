import QtQuick
import AsyaConnect

// What needs the vault's password and nothing else (board `vault-password`): checking it, the switch of
// this computer's credential store, taking a security key away. `task` says which.
VaultDialog {
    id: dialog

    // "check", "turnOnKeyring", "setUpKeyringAgain", "turnOffKeyring" or "removeKey".
    property string task: "check"
    property string keyId
    readonly property var tasks: ({
        check: { title: "Check your vault password", text: "To see whether you still know it. Nothing is changed.", button: "Check" },
        turnOnKeyring: { title: "Let this computer open the vault", text: "The vault then opens by itself when you log in. Whoever can use your account here can open it.", button: "Turn on" },
        setUpKeyringAgain: { title: "Let this computer open the vault", text: "The key that this computer had for the vault no longer opens it. It gets a new one.", button: "Set up again" },
        turnOffKeyring: { title: "Enter your vault password to take this away", text: "This computer then no longer opens the vault by itself.", button: "Take it away" },
        removeKey: { title: "Enter your vault password to take this away", text: dialog.keyName + " then no longer opens the vault.", button: "Take it away" }
    })

    title: tasks[task].title
    text: tasks[task].text
    first: field
    problem: form.error === "" ? problemText : ""

    onAccepted: {
        if (busy)
            return
        if (task === "check")
            ask(Vault.checkPassword(field))
        else if (task === "turnOnKeyring")
            ask(Vault.turnOnKeyring(field))
        else if (task === "setUpKeyringAgain")
            ask(Vault.setUpKeyringAgain(field))
        else if (task === "turnOffKeyring")
            ask(Vault.turnOffKeyring(field))
        else {
            host.removedKey = keyName
            ask(Vault.removeSecurityKey(field, keyId))
        }
    }
    onEnded: (action, kind) => {
        if (kind === "") {
            Tree.tellUser(Security.doneText(action, keyName), "", "")
            host.close()
        } else
            field.forceActiveFocus(Qt.TabFocusReason)
    }

    FormField {
        id: form
        width: parent.width
        label: "Vault password"
        error: dialog.wrong(["wrongPassword", "emptyPassword", "notText"])
        SecretField {
            id: field
            objectName: "vaultPassword"
            width: parent.width
            name: "Vault password"
            about: form.about
            invalid: form.error !== ""
            readOnly: dialog.busy
        }
    }
    leading: Button {
        objectName: "forgotButton"
        visible: dialog.task === "check"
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
            objectName: "doButton"
            kind: "accent"
            key: "Enter"
            text: dialog.tasks[dialog.task].button
            waiting: dialog.busy
            onClicked: dialog.accepted()
        }
    ]
}
