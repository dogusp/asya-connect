pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Templates as T
import AsyaConnect

// The older copies of the vault, and what opens each (board `vault-copies`). Chosen ones can be deleted,
// which asks once more.
VaultDialog {
    id: dialog

    property var chosen: ({})
    readonly property list<string> paths: Vault.olderPaths
    readonly property int count: paths.filter((path) => chosen[path] === true).length

    wide: Theme.dialogWide
    title: paths.length === 1 ? "1 older copy of the vault" : paths.length + " older copies of the vault"
    text: "They were put aside because they may hold something your vault doesn't. Asya Connect never deletes one by itself."
    first: closeButton
    onAccepted: host.close()
    // The last one was deleted.
    onPathsChanged: if (paths.length === 0) Qt.callLater(host.close)

    function choose(path) {
        const next = Object.assign({}, chosen)
        next[path] = next[path] !== true
        chosen = next
    }

    ListView {
        id: list
        objectName: "copies"
        width: parent.width
        height: Math.min(contentHeight, Theme.credentialList)
        clip: true
        model: dialog.paths
        boundsBehavior: Flickable.StopAtBounds
        Accessible.role: Accessible.List
        Accessible.name: "Older copies"
        T.ScrollBar.vertical: ScrollBar { Accessible.name: "Older copies" }
        delegate: Item {
            id: row
            required property int index
            required property string modelData
            readonly property string when: Security.olderDate(Vault.olderDates[index] ?? "")

            width: list.width
            height: words.height + 2 * Theme.space8

            Separator { width: parent.width }
            CheckBox {
                id: box
                objectName: "copyBox"
                anchors { left: parent.left; leftMargin: Theme.space4; right: size.left; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
                checked: dialog.chosen[row.modelData] === true
                text: row.when
                hint: (Vault.olderOpens[row.index] ?? "")
                onClicked: dialog.choose(row.modelData)
                onActiveFocusChanged: if (activeFocus) list.positionViewAtIndex(row.index, ListView.Contain)
            }
            // As high as the words need to be.
            Item { id: words; width: 1; height: box.implicitHeight }
            Label {
                id: size
                anchors { right: parent.right; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
                text: Security.sizeText(Vault.olderSizes[row.index] ?? "")
                color: Theme.soft
            }
        }
    }
    leading: Button {
        text: "Copy the path"
        enabled: dialog.paths.length > 0
        onClicked: {
            Security.copyText(dialog.paths.find((path) => dialog.chosen[path] === true) ?? dialog.paths[0])
            Tree.tellUser("The path was copied.", "", "")
        }
    }
    buttons: [
        Button {
            objectName: "deleteButton"
            kind: "neg"
            enabled: dialog.count > 0
            text: dialog.count > 0 ? "Delete " + dialog.count + "…" : "Delete…"
            onClicked: dialog.host.show("deleteCopies", { paths: dialog.paths.filter((path) => dialog.chosen[path] === true), back: "olderCopies" })
        },
        Button {
            id: closeButton
            objectName: "closeButton"
            kind: "accent"
            key: "Enter"
            text: "Close"
            onClicked: dialog.host.close()
        }
    ]
}
