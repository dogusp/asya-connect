import QtQuick
import AsyaConnect

// A dialog that asks something of the vault: it waits for the end of what it asked (`ask`) and hears it in
// `ended`. `problemKind` and `problemText` say why it did not go, until the next try.
Dialog {
    id: dialog

    // Dialogs.qml, which shows it.
    required property var host
    // It is of no use once the vault is locked.
    property bool needsOpen: true
    // The vault asks for it, not the user.
    property bool byVault: false
    // For the steps with a security key that take its place: what they are for, and the key's new name.
    property string keyAction: "open"
    property string keyName

    property int request: 0
    readonly property bool busy: request > 0
    property string problemKind
    property string problemText

    signal ended(string action, string kind, string text)

    function ask(number) {
        problemKind = ""
        problemText = ""
        request = number
    }
    // What is wrong with a field: only for these kinds.
    function wrong(kinds) {
        return kinds.includes(problemKind) ? problemText : ""
    }

    onRejected: host.close()

    Connections {
        target: Vault
        function onFinished(request, action, kind, text) {
            if (dialog.request <= 0 || request !== dialog.request)
                return
            dialog.request = 0
            dialog.problemKind = kind
            dialog.problemText = text
            // Without a step that could be shown, the key's own dialog still says what went wrong.
            if (Security.isAboutKey(kind))
                dialog.host.show("key", { action: action, name: dialog.keyName, problemKind: kind, problemText: text })
            else
                dialog.ended(action, kind, text)
        }
    }
}
