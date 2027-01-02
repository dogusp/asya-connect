import QtQuick
import AsyaConnect

// Adding a credential, changing what is not secret of one, and putting another secret in its place (board
// `credential-edit`). `task` says which. The secret that is there is never shown here.
VaultDialog {
    id: dialog

    // "add", "edit" or "replace".
    property string task: "add"
    property string kind: "password"
    property string kindText: "Password"
    property string old
    property string oldUser

    readonly property list<string> kindWords: ["password", "sshKey", "keyPassphrase", "token"]
    readonly property bool hasUser: kind === "password" || kind === "sshKey"
    readonly property bool takesSecret: task !== "edit"
    readonly property string secretName: kind === "sshKey" || kind === "keyPassphrase" ? "Passphrase" : kind === "token" ? "Token" : "Password"
    // The requests of an edit that still have to be made: each change is one of its own.
    property list<string> toDo
    readonly property bool choosing: busy && asks === "key"
    property string asks

    wide: Theme.dialogWide
    title: task === "add" ? "Add a credential" : task === "edit" ? "Edit " + old
         : "Replace the " + (kind === "sshKey" ? "key" : secretName.toLowerCase()) + " of " + old
    first: task === "replace" ? (kind === "sshKey" ? chooseKey : secret) : task === "edit" && hasUser ? user : called
    problem: naming.error === "" && secretForm.error === "" && keyForm.error === "" ? problemText : ""

    function save() {
        if (busy)
            return
        asks = "save"
        if (task === "add")
            ask(Vault.addCredential(kind, called.text, hasUser ? user.text : "", notes.text, secret, keyFile.text))
        else if (task === "replace")
            ask(Vault.replaceCredential(old, kind, hasUser ? user.text : "", secret, keyFile.text))
        else {
            const what = []
            if (hasUser && user.text !== oldUser)
                what.push("user")
            if (notes.text !== Vault.shownNotes)
                what.push("notes")
            // The last one, as the others call it by its old name.
            if (called.text !== old)
                what.push("name")
            toDo = what
            goOn()
        }
    }
    function goOn() {
        if (toDo.length === 0) {
            host.close()
            return
        }
        const next = toDo[0]
        toDo = toDo.slice(1)
        ask(next === "user" ? Vault.changeUser(old, user.text)
            : next === "notes" ? Vault.changeNotes(old, notes.text)
            : Vault.renameCredential(old, called.text))
    }
    function takeKey(number) {
        asks = "key"
        ask(number)
    }

    onAccepted: save()
    onEnded: (action, kind) => {
        if (kind !== "") {
            const at = kind === "credentialName" ? called : kind === "noKey" || kind === "notAPrivateKey" ? chooseKey : secret
            if (at.visible)
                at.forceActiveFocus(Qt.TabFocusReason)
        } else if (action === "takeKey")
            secret.forceActiveFocus(Qt.TabFocusReason)
        else if (task === "edit")
            goOn()
        else
            host.close()
    }
    // A key that was chosen and not saved is forgotten.
    onLeaving: Vault.closeEditor()
    Component.onCompleted: if (task !== "add") Vault.showCredential(old)

    FormField {
        width: parent.width
        visible: dialog.task === "add"
        label: "Kind"
        Segmented {
            objectName: "kinds"
            width: parent.width
            name: "Kind"
            texts: ["Password", "SSH key", "Key passphrase", "Token"]
            current: dialog.kindWords.indexOf(dialog.kind)
            enabled: !dialog.busy
            onChosen: (index) => {
                // What was typed for one kind is nothing for another.
                Security.wipe(secret)
                dialog.problemKind = ""
                dialog.problemText = ""
                dialog.kind = dialog.kindWords[index]
            }
        }
    }
    FormField {
        id: naming
        width: parent.width
        visible: dialog.task !== "replace"
        label: "Name"
        hint: dialog.task === "edit" && called.text !== dialog.old ? "Connections refer to it by its name. Those that use the old one ask when they connect." : ""
        error: dialog.wrong(["credentialName"])
        TextField {
            id: called
            objectName: "credentialName"
            width: parent.width
            implicitHeight: Theme.fieldHeight
            name: "Name"
            mono: true
            text: dialog.old
            about: naming.about
            invalid: naming.error !== ""
            readOnly: dialog.busy
        }
    }
    FormField {
        id: userForm
        width: parent.width
        visible: dialog.hasUser
        label: "User name"
        hint: "Used when a connection gives none"
        TextField {
            id: user
            objectName: "userName"
            width: parent.width
            implicitHeight: Theme.fieldHeight
            name: "User name"
            placeholderText: "Optional"
            text: dialog.oldUser
            about: userForm.about
            readOnly: dialog.busy
        }
    }
    FormField {
        id: keyForm
        width: parent.width
        visible: dialog.takesSecret && dialog.kind === "sshKey"
        label: "Key"
        error: dialog.wrong(["noKey", "notAPrivateKey"])
        Column {
            width: parent.width
            spacing: Theme.space8
            Row {
                spacing: Theme.space8
                Button {
                    id: chooseKey
                    objectName: "chooseKey"
                    text: "Choose a file…"
                    waiting: dialog.busy
                    onClicked: dialog.takeKey(Vault.chooseKeyFile())
                }
                Button {
                    objectName: "pasteKey"
                    text: "Paste"
                    waiting: dialog.busy
                    onClicked: dialog.takeKey(Vault.pasteKey())
                }
                Button {
                    visible: dialog.choosing && Shell.dialogOpen
                    kind: "flat"
                    text: "Stop waiting"
                    onClicked: Shell.giveUpDialog()
                }
            }
            StateLine {
                objectName: "keyFacts"
                width: parent.width
                visible: Vault.newKey !== ""
                kind: "yes"
                text: Vault.newKeyText !== "" ? Vault.newKeyText + " · " + Vault.newKey : Vault.newKey
            }
        }
    }
    FormField {
        id: fileForm
        width: parent.width
        visible: dialog.takesSecret && dialog.kind === "keyPassphrase"
        label: "Key file"
        hint: "Where the key is that this passphrase opens"
        TextField {
            id: keyFile
            objectName: "keyFile"
            width: parent.width
            implicitHeight: Theme.fieldHeight
            name: "Key file"
            mono: true
            text: dialog.task === "replace" ? Vault.shownKeyFile : ""
            about: fileForm.about
            readOnly: dialog.busy
        }
    }
    FormField {
        id: secretForm
        width: parent.width
        visible: dialog.takesSecret
        label: dialog.secretName
        hint: make.made && secret.length > 0 ? "20 characters. It is shown this once." : dialog.kind === "sshKey" ? "Leave it empty if the key has none" : ""
        error: dialog.wrong(["wrongPassphrase", "credentialField", "emptyPassword", "notText"])
        SecretField {
            id: secret
            objectName: "secret"
            width: parent.width - (make.visible ? make.width + Theme.space8 : 0)
            name: dialog.secretName
            about: secretForm.about
            invalid: secretForm.error !== ""
            readOnly: dialog.busy
            onTextEdited: make.made = false
        }
        Button {
            id: make
            objectName: "makeOne"
            property bool made: false
            anchors.right: parent.right
            implicitHeight: Theme.fieldHeight
            visible: dialog.kind === "password"
            text: "Make one"
            waiting: dialog.busy
            onClicked: {
                if (Security.makePassword(secret)) {
                    made = true
                    secret.shown = true
                    secret.forceActiveFocus(Qt.TabFocusReason)
                }
            }
        }
    }
    FormField {
        width: parent.width
        visible: dialog.task === "edit"
        label: dialog.kindText
        Item {
            width: parent.width
            height: Theme.fieldHeight
            Label {
                anchors.verticalCenter: parent.verticalCenter
                text: "Stays as it is"
                color: Theme.soft
            }
            Button {
                objectName: "replaceSecret"
                anchors { right: parent.right; verticalCenter: parent.verticalCenter }
                text: "Replace…"
                waiting: dialog.busy
                onClicked: dialog.host.show("credential", { task: "replace", kind: dialog.kind, kindText: dialog.kindText, old: dialog.old, oldUser: dialog.oldUser })
            }
        }
    }
    FormField {
        width: parent.width
        visible: dialog.task !== "replace"
        label: "Notes"
        TextArea {
            id: notes
            objectName: "notes"
            width: parent.width
            name: "Notes"
            placeholderText: "Optional"
            text: dialog.task === "edit" ? Vault.shownNotes : ""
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
            objectName: "saveButton"
            kind: "accent"
            key: "Enter"
            text: dialog.task === "replace" ? "Replace" : "Save"
            waiting: dialog.busy
            enabled: dialog.task === "replace" || called.length > 0
            onClicked: dialog.save()
        }
    ]
}
