pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Templates as T
import AsyaConnect

// Credentials for an encrypted file (board `credential-edit`): which, the file's own password, and the
// vault's, as a secret leaves it. The file is chosen in the system's dialog, while the passwords stay in
// their fields.
VaultDialog {
    id: dialog

    property var chosen: ({})
    readonly property list<string> ids: Object.keys(chosen).filter((id) => chosen[id] === true)
    readonly property bool ready: ids.length > 0 && fresh.ready && mine.length > 0

    wide: Theme.dialogWide
    title: "Export credentials"
    first: list
    problem: form.error === "" && fresh.error === "" ? problemText : ""

    function choose(id) {
        const next = Object.assign({}, chosen)
        next[id] = next[id] !== true
        chosen = next
    }
    function write() {
        ask(Vault.exportCredentials(mine, fresh.field, ids))
    }
    onAccepted: {
        if (busy || !ready)
            return
        if (Vault.exportFile === "")
            ask(Vault.chooseExportFile())
        else
            write()
    }
    onEnded: (action, kind) => {
        if (action === "chooseExport" && kind === "")
            write()
        else if (action === "export" && kind === "")
            host.close()
        else if (kind === "wrongPassword")
            mine.forceActiveFocus(Qt.TabFocusReason)
    }
    onLeaving: Vault.forgetExport()

    Card {
        width: parent.width
        height: list.height + 2 * Theme.space4
        color: Theme.win
        ListView {
            id: list
            objectName: "exportList"
            anchors { left: parent.left; right: parent.right; top: parent.top; margins: Theme.space4 }
            height: Math.min(contentHeight, 6 * Theme.menuItemHeight)
            clip: true
            model: Credentials
            currentIndex: 0
            activeFocusOnTab: true
            boundsBehavior: Flickable.StopAtBounds
            Accessible.role: Accessible.List
            Accessible.name: "What is exported"
            T.ScrollBar.vertical: ScrollBar { Accessible.name: "What is exported" }
            // One Tab stop: the arrows move, Space chooses.
            Keys.onSpacePressed: if (currentItem && !dialog.busy) dialog.choose(currentItem.credentialId)
            delegate: Item {
                id: row
                required property int index
                required property string credentialId
                required property string name
                required property string kindText
                width: list.width
                height: Theme.menuItemHeight

                Accessible.role: Accessible.CheckBox
                Accessible.name: name + ", " + kindText
                Accessible.checkable: true
                Accessible.checked: dialog.chosen[credentialId] === true
                Accessible.focused: list.activeFocus && ListView.isCurrentItem
                Accessible.onPressAction: dialog.choose(credentialId)

                CheckBox {
                    anchors { left: parent.left; leftMargin: Theme.space8; right: what.left; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
                    Accessible.ignored: true
                    focusPolicy: Qt.NoFocus
                    mono: true
                    text: row.name
                    checked: dialog.chosen[row.credentialId] === true
                    enabled: !dialog.busy
                    onClicked: {
                        list.currentIndex = row.index
                        dialog.choose(row.credentialId)
                    }
                }
                Label {
                    id: what
                    Accessible.ignored: true
                    anchors { right: parent.right; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
                    text: row.kindText
                    style: Theme.small
                    color: Theme.muted
                }
                FocusRing { visible: list.activeFocus && row.ListView.isCurrentItem }
            }
        }
    }
    NewPassword {
        id: fresh
        width: parent.width
        enabled: !dialog.busy
        label: "Password for the file"
        error: dialog.wrong(["emptyPassword", "passwordTooShort", "notText"])
    }
    Note {
        width: parent.width
        text: "Whoever has the file and this password has these credentials."
    }
    FormField {
        id: form
        width: parent.width
        label: "Vault password"
        error: dialog.wrong(["wrongPassword"])
        SecretField {
            id: mine
            objectName: "vaultPassword"
            width: parent.width
            name: "Vault password"
            about: form.about
            invalid: form.error !== ""
            readOnly: dialog.busy
        }
    }
    leading: Button {
        visible: Shell.dialogOpen
        kind: "flat"
        text: "Stop waiting"
        onClicked: Shell.giveUpDialog()
    }
    buttons: [
        Button {
            objectName: "cancelButton"
            text: "Cancel"
            onClicked: dialog.rejected()
        },
        Button {
            objectName: "exportButton"
            kind: "accent"
            text: Shell.dialogOpen ? "Waiting for the file…" : dialog.busy ? "Encrypting…" : "Save the file…"
            enabled: dialog.busy || dialog.ready
            waiting: dialog.busy
            onClicked: dialog.accepted()
        }
    ]
}
