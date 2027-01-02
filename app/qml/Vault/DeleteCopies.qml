import QtQuick
import AsyaConnect

// Older copies of the vault are deleted for good, so it asks.
VaultDialog {
    id: dialog

    property var paths: []
    // The dialog it came from.
    property string back

    wide: Theme.dialogWide
    title: paths.length === 1 ? "Delete 1 older copy?" : "Delete " + paths.length + " older copies?"
    text: "A credential that is only in " + (paths.length === 1 ? "it" : "them") + " is gone for good. Your vault itself isn't touched."
    first: cancel
    problem: problemText

    function leave() {
        if (back !== "" && Vault.olderPaths.length > 0)
            host.show(back)
        else
            host.close()
    }
    onRejected: {
        // Dialog's own closes; where it came from comes after it.
        if (back !== "" && Vault.olderPaths.length > 0)
            Qt.callLater(host.show, back)
    }
    onEnded: (action, kind) => { if (kind === "") leave() }

    buttons: [
        Button {
            id: cancel
            objectName: "cancelButton"
            text: "Cancel"
            onClicked: dialog.rejected()
        },
        Button {
            objectName: "deleteButton"
            kind: "neg"
            text: "Delete " + dialog.paths.length
            waiting: dialog.busy
            onClicked: dialog.ask(Vault.removeOlder(dialog.paths))
        }
    ]
}
