import QtQuick
import AsyaConnect

// One more security key that opens the vault: the password and a name, then the key's steps (KeySteps.qml).
VaultDialog {
    id: dialog

    property alias name: called.text

    keyAction: "addKey"
    keyName: called.text
    iconPath: Icons.usbkey
    title: "Add a security key"
    text: "It opens the vault instead of the password. The password keeps working, so a lost key locks nobody out."
    first: field
    problem: form.error === "" && naming.error === "" ? problemText : ""

    onAccepted: if (!busy && field.length > 0 && called.length > 0) ask(Vault.addSecurityKey(field, called.text))
    onEnded: (action, kind) => {
        if (kind === "") {
            Tree.tellUser(Security.doneText(action, called.text), "Add another", "addKey")
            host.close()
        } else
            (kind === "name" ? called : field).forceActiveFocus(Qt.TabFocusReason)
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
    FormField {
        id: naming
        width: parent.width
        label: "Name"
        hint: "To tell it from your other keys."
        error: dialog.wrong(["name"])
        TextField {
            id: called
            objectName: "keyName"
            width: parent.width
            implicitHeight: Theme.fieldHeight
            name: "Name"
            about: naming.about
            invalid: naming.error !== ""
            readOnly: dialog.busy
        }
    }
    buttons: [
        Button {
            objectName: "cancelButton"
            text: "Cancel"
            onClicked: {
                if (dialog.busy)
                    Vault.cancelKey()
                dialog.rejected()
            }
        },
        Button {
            objectName: "continueButton"
            kind: "accent"
            key: "Enter"
            text: "Continue"
            enabled: dialog.busy || field.length > 0 && called.length > 0
            waiting: dialog.busy
            onClicked: dialog.accepted()
        }
    ]
}
