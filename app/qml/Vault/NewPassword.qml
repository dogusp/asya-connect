import QtQuick
import AsyaConnect

// A new password, twice, with how strong it is. `ready` is true when both are the same and there is
// something in them.
Column {
    id: both

    property string label: "New password"
    property string repeatLabel: "Repeat"
    property string error
    property bool sideBySide: false
    readonly property Item field: first
    property bool same: false
    readonly property bool ready: first.length > 0 && same

    spacing: Theme.space16

    function look() {
        same = Vault.sameText(first, second)
        Vault.showStrength(first)
    }
    Component.onCompleted: Vault.showStrength(null)
    Component.onDestruction: Vault.showStrength(null)

    FormField {
        width: both.width
        label: both.label
        error: both.error
        SecretField {
            id: first
            objectName: "newPassword"
            width: parent.width
            name: both.label
            about: both.error
            invalid: both.error !== ""
            onLengthChanged: both.look()
            onTextEdited: both.look()
        }
    }
    StrengthBar {
        width: both.width
        parts: Vault.strengthParts
        word: Vault.strengthWord
        hint: Vault.strengthHint
    }
    FormField {
        width: both.width
        id: repeated
        label: both.repeatLabel
        // Said while it can't become right any more, not at the first letter.
        error: second.length > 0 && !both.same && (!second.activeFocus || second.length >= first.length) ? "This isn't the same as above." : ""
        SecretField {
            id: second
            objectName: "repeatPassword"
            width: parent.width
            name: both.repeatLabel
            about: repeated.about
            invalid: repeated.error !== ""
            onLengthChanged: both.look()
            onTextEdited: both.look()
        }
    }
}
