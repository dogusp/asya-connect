import QtQuick
import AsyaConnect

// The password of the export that was chosen.
VaultDialog {
    id: dialog

    title: "Import credentials"
    first: field
    problem: form.error === "" ? problemText : ""

    onAccepted: if (!busy) ask(Vault.readExport(field))
    onRejected: Vault.forgetImport()
    onEnded: (action, kind) => {
        if (action === "readExport" && kind === "")
            host.show("importList")
        else
            field.forceActiveFocus(Qt.TabFocusReason)
    }

    Label {
        objectName: "importPath"
        width: parent.width
        wrapMode: Text.WrapAnywhere
        text: Vault.importFile
        style: Theme.mono
        color: Theme.muted
    }
    FormField {
        id: form
        width: parent.width
        label: "Password of this file"
        hint: "The one it was exported with, not your vault's."
        error: dialog.wrong(["wrongExportPassword", "wrongPassword", "emptyPassword", "notText"])
        SecretField {
            id: field
            objectName: "exportPassword"
            width: parent.width
            name: "Password of this file"
            about: form.about
            invalid: form.error !== ""
            readOnly: dialog.busy
        }
    }
    leading: Button {
        kind: "flat"
        text: Shell.dialogOpen ? "Stop waiting" : "Choose another file…"
        onClicked: Shell.dialogOpen ? Shell.giveUpDialog() : dialog.ask(Vault.chooseImportFile())
    }
    buttons: [
        Button {
            objectName: "cancelButton"
            text: "Cancel"
            onClicked: dialog.rejected()
        },
        Button {
            objectName: "continueButton"
            kind: "accent"
            key: "Enter"
            text: "Continue"
            waiting: dialog.busy
            onClicked: dialog.accepted()
        }
    ]
}
