pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Templates as T
import AsyaConnect

// What is in the export, and what becomes of each (board `credential-edit`). Nothing of the vault's own is
// replaced unless the user says so.
VaultDialog {
    id: dialog

    readonly property real quarter: (list.width - 2 * Theme.space12) / 4

    wide: Theme.dialogList
    title: list.count === 1 ? "Import 1 credential" : "Import " + list.count + " credentials"
    text: "A name you have already gets a free one beside yours. To put the file's in place of yours, choose Replace mine."
    first: cancel
    problem: problemText

    onAccepted: if (!busy && Vault.importTakes > 0) ask(Vault.importCredentials())
    onRejected: Vault.forgetImport()
    onEnded: (action, kind, text) => {
        if (kind === "")
            host.close()
        else if (kind === "outdatedImport")
            host.show("importFile", { problemKind: kind, problemText: text })
    }

    Row {
        width: parent.width
        leftPadding: Theme.space12
        Repeater {
            model: ["In the file", "Kind", "In your vault", "Import"]
            Label {
                required property string modelData
                width: dialog.quarter
                text: modelData
                style: Theme.small
                color: Theme.muted
            }
        }
    }
    ListView {
        id: list
        objectName: "importRows"
        width: parent.width
        height: Math.min(contentHeight, Theme.credentialList)
        clip: true
        model: ImportItems
        boundsBehavior: Flickable.StopAtBounds
        // The one whose choice has the focus stays while the list is scrolled.
        currentIndex: -1
        Accessible.role: Accessible.List
        Accessible.name: "What is in the file"
        T.ScrollBar.vertical: ScrollBar { Accessible.name: "What is in the file" }
        delegate: Item {
            id: row
            required property int index
            required property string name
            required property string kindText
            required property string user
            required property string taken
            required property string differs
            required property string take
            required property string newName
            required property string problem
            // The user types another name.
            property bool naming: false
            readonly property bool open: problem === "" && taken !== "same"
            readonly property list<string> takes: taken === "other" ? ["add", "name", "replace", "leave"] : ["add", "name", "leave"]
            readonly property string added: newName !== "" && newName !== name ? "Add as " + newName : "Add"

            width: list.width
            height: Math.max(Theme.settingsRow, about.height + 2 * Theme.space8, form.visible ? form.height + 2 * Theme.space8 : 0)

            Accessible.role: Accessible.ListItem
            Accessible.name: name + ", " + kindText

            Separator { width: parent.width }
            Column {
                x: Theme.space12
                anchors.verticalCenter: parent.verticalCenter
                width: dialog.quarter - Theme.space8
                Label { width: parent.width; text: row.name; style: Theme.mono }
                Label { width: parent.width; visible: text !== ""; text: row.user; style: Theme.small; color: Theme.soft }
            }
            Label {
                x: Theme.space12 + dialog.quarter
                anchors.verticalCenter: parent.verticalCenter
                width: dialog.quarter - Theme.space8
                text: row.kindText
                color: Theme.soft
            }
            Item {
                id: about
                x: Theme.space12 + 2 * dialog.quarter
                anchors.verticalCenter: parent.verticalCenter
                width: dialog.quarter - Theme.space8
                height: row.problem !== "" ? broken.height : rowState.height
                StateLine {
                    id: broken
                    width: parent.width
                    visible: row.problem !== ""
                    kind: "no"
                    style: Theme.ui
                    text: row.problem
                }
                Label {
                    id: rowState
                    width: parent.width
                    visible: row.problem === ""
                    wrapMode: Text.Wrap
                    color: Theme.soft
                    text: row.taken === "no" ? "Not there" : row.taken === "same" ? "The same" : row.differs
                }
            }
            Label {
                x: Theme.space12 + 3 * dialog.quarter
                anchors.verticalCenter: parent.verticalCenter
                visible: !row.open
                text: row.problem !== "" ? "Can't be imported" : "Left out"
                color: Theme.muted
            }
            Choice {
                id: choice
                objectName: "take"
                x: Theme.space12 + 3 * dialog.quarter
                anchors.verticalCenter: parent.verticalCenter
                width: dialog.quarter
                visible: row.open && !row.naming
                enabled: !dialog.busy
                name: "What becomes of " + row.name
                texts: row.takes.map((take) => take === "add" ? row.added : take === "name" ? "Add under another name…" : take === "replace" ? "Replace mine" : "Leave out")
                current: Math.max(0, row.takes.indexOf(row.take))
                onActiveFocusChanged: if (activeFocus) list.positionViewAtIndex(row.index, ListView.Contain)
                onChosen: (index) => {
                    if (row.takes[index] !== "name") {
                        ImportItems.answer(row.index, row.takes[index], "")
                        return
                    }
                    row.naming = true
                    other.text = row.newName
                    other.selectAll()
                    Qt.callLater(() => other.forceActiveFocus(Qt.TabFocusReason))
                }
            }
            FormField {
                id: form
                x: Theme.space12 + 3 * dialog.quarter
                anchors.verticalCenter: parent.verticalCenter
                width: dialog.quarter
                visible: row.naming
                TextField {
                    id: other
                    objectName: "otherName"
                    width: parent.width
                    mono: true
                    name: "Another name for " + row.name
                    about: form.about
                    invalid: form.error !== ""
                    onTextEdited: form.error = ""
                    function finish(keep) {
                        if (keep && !ImportItems.answer(row.index, "add", text)) {
                            form.error = "This name can't be used."
                            return
                        }
                        row.naming = false
                        choice.forceActiveFocus(Qt.TabFocusReason)
                    }
                    Keys.onReturnPressed: finish(true)
                    Keys.onEnterPressed: finish(true)
                    Keys.onEscapePressed: finish(false)
                    // Clicked or tabbed away from: as typed, when it can be.
                    onEditingFinished: if (!activeFocus && row.naming && ImportItems.answer(row.index, "add", text)) row.naming = false
                }
            }
        }
    }
    leading: Label {
        objectName: "importSummary"
        height: Theme.controlHeight
        style: Theme.small
        color: Theme.soft
        text: Vault.importTakes === 0 ? "Nothing is imported."
            : Vault.importTakes + (Vault.importTakes === 1 ? " is imported" : " are imported")
              + (Vault.importReplaces === 0 ? "." : ", " + Vault.importReplaces + (Vault.importReplaces === 1 ? " replaces yours." : " replace yours."))
    }
    buttons: [
        Button {
            id: cancel
            objectName: "cancelButton"
            text: "Cancel"
            onClicked: dialog.rejected()
        },
        Button {
            objectName: "importButton"
            kind: "accent"
            text: "Import " + Vault.importTakes
            enabled: dialog.busy || Vault.importTakes > 0
            waiting: dialog.busy
            onClicked: dialog.accepted()
        }
    ]
}
