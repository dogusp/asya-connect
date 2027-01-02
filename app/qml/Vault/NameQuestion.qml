import QtQuick
import AsyaConnect

// Another name for something: `renamed` comes with it, and who uses this asks the vault.
VaultDialog {
    id: dialog

    property string old
    property bool mono: false
    property string hint
    property list<string> kinds: ["name"]

    signal renamed(string name)

    first: field
    problem: form.error === "" ? problemText : ""
    onAccepted: {
        if (busy || field.length === 0)
            return
        if (field.text === old)
            host.close()
        else
            renamed(field.text)
    }
    onEnded: (action, kind) => {
        if (kind === "")
            host.close()
        else
            field.forceActiveFocus(Qt.TabFocusReason)
    }
    Component.onCompleted: field.selectAll()

    FormField {
        id: form
        width: parent.width
        label: "Name"
        hint: dialog.hint
        error: dialog.wrong(dialog.kinds)
        TextField {
            id: field
            objectName: "nameField"
            width: parent.width
            implicitHeight: Theme.fieldHeight
            name: "Name"
            text: dialog.old
            mono: dialog.mono
            about: form.about
            invalid: form.error !== ""
            readOnly: dialog.busy
        }
    }
    buttons: [
        Button {
            objectName: "cancelButton"
            text: "Cancel"
            onClicked: dialog.rejected()
        },
        Button {
            objectName: "renameButton"
            kind: "accent"
            key: "Enter"
            text: "Rename"
            enabled: field.length > 0
            waiting: dialog.busy
            onClicked: dialog.accepted()
        }
    ]
}
