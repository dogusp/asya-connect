import QtQuick
import AsyaConnect

// What is to be done with a security key, step by step (board `security-key`): putting it in, choosing,
// its PIN, the touches; and what went wrong, in the place of the waiting line. The steps and their words
// are the core's (`Vault.keyStage`).
VaultDialog {
    id: dialog

    // "open", "addKey" or "resetPassword".
    property string action: "open"
    // The new key's name.
    property string name

    readonly property bool opens: action === "open"
    readonly property bool over: problemKind !== ""
    readonly property bool asksPin: !over && Vault.keyStage === "pin"
    readonly property bool flatpak: problemKind === "keyNotAllowedByFlatpak"
    // The last step that had words, which stay while the key works.
    property string stage
    readonly property list<string> words: Security.keyStep(stage, action, said)
    property string said

    needsOpen: !opens
    wide: opens && !flatpak ? Theme.dialogNarrow : flatpak ? Theme.dialogWide : Theme.dialogWidth
    iconPath: Icons.usbkey
    tone: flatpak ? "warn" : "accent"
    title: flatpak ? "Flatpak doesn't let Asya Connect see security keys"
         : over && words[0] === "" ? (opens ? "Unlock with a security key" : action === "addKey" ? "Add a security key" : "Set a new vault password")
         : words[0]
    text: flatpak ? "Allow it once, in a terminal. Then start Asya Connect again." : over || asksPin ? "" : words[1]
    first: asksPin ? pin : flatpak ? command.button : over && again.visible ? again : cancel

    function follow() {
        if (Vault.keyStage === "" || (Vault.keyStage === "working" && stage !== ""))
            return
        stage = Vault.keyStage
        said = Vault.keyText
        host.enter(dialog)
    }
    Component.onCompleted: follow()

    function end() {
        if (!over)
            Vault.cancelKey()
        host.close()
    }
    function usePassword() {
        if (!over)
            Vault.cancelKey()
        host.show("unlock")
    }
    function tryAgain() {
        if (action === "addKey")
            host.show("addKey", { name: name })
        else if (action === "resetPassword")
            host.show("resetPassword")
        else {
            problemKind = ""
            problemText = ""
            stage = ""
            said = ""
            Vault.openWithSecurityKey()
        }
    }
    function givePin() {
        if (asksPin && pin.length > 0)
            Vault.answerPin(pin)
    }

    onRejected: end()
    onAccepted: if (asksPin) givePin()

    Connections {
        target: Vault
        function onKeyStageChanged() { dialog.follow() }
        function onKeyTextChanged() { dialog.follow() }
        function onPinTroubleChanged() { if (dialog.asksPin) pin.forceActiveFocus(Qt.TabFocusReason) }
        function onFinished(request, action, kind, text) {
            if (action !== dialog.action)
                return
            if (kind === "") {
                const said = Security.doneText(action, dialog.name)
                if (action === "addKey")
                    Tree.tellUser(said, "Add another", "addKey")
                else if (said !== "")
                    Tree.tellUser(said, "", "")
                dialog.host.close()
            } else if (kind === "cancelled" || kind === "openedOtherwise") {
                dialog.host.close()
            } else if (kind === "replaced") {
                return
            } else if (!Security.isAboutKey(kind)) {
                // What was typed before is wrong: back to where it can be typed.
                if (action === "addKey")
                    dialog.host.show("addKey", { name: dialog.name, problemKind: kind, problemText: text })
                else if (action === "resetPassword")
                    dialog.host.show("resetPassword", { problemKind: kind, problemText: text })
                else if (Security.isTrouble(kind))
                    dialog.host.show("trouble", { kind: kind, why: text })
                else
                    dialog.host.show("unlock", { problemKind: kind, problemText: text })
            } else {
                dialog.problemKind = kind
                dialog.problemText = text
                dialog.host.enter(dialog)
            }
        }
    }

    Row {
        visible: !dialog.over && !dialog.asksPin && dialog.stage !== "systemWindow"
        spacing: Theme.space10
        Spinner { anchors.verticalCenter: parent.verticalCenter }
        Label {
            objectName: "waiting"
            text: Vault.keyStage === "working" ? "The key is working" : "Waiting for the key · 60 seconds"
            color: Theme.soft
        }
    }
    FormField {
        id: form
        width: parent.width
        visible: dialog.asksPin
        label: "PIN"
        hint: "The PIN of the key itself. Asya Connect doesn't keep it."
        error: Vault.pinTrouble
        SecretField {
            id: pin
            objectName: "pin"
            width: parent.width
            eye: false
            name: Vault.keyCallsItself !== "" ? "PIN of " + Vault.keyCallsItself : "PIN"
            about: form.about
            invalid: form.error !== ""
        }
    }
    StateLine {
        objectName: "keyProblem"
        width: parent.width
        visible: dialog.over && !dialog.flatpak
        kind: "error"
        style: Theme.ui
        text: dialog.over && !dialog.flatpak ? dialog.problemText : ""
    }
    CommandCard {
        id: command
        width: parent.width
        visible: dialog.flatpak
        text: Vault.keyAllowCommand
    }
    Label {
        width: parent.width
        visible: dialog.flatpak
        wrapMode: Text.Wrap
        style: Theme.small
        prose: true
        color: Theme.muted
        text: "This lets it use every device of this computer, as Flatpak has no smaller permission that is enough."
    }

    leading: Button {
        objectName: "usePassword"
        visible: dialog.opens
        kind: "flat"
        text: "Use the password"
        onClicked: dialog.usePassword()
    }
    buttons: [
        Button {
            id: cancel
            objectName: "cancelButton"
            text: dialog.over ? "Close" : "Cancel"
            onClicked: dialog.end()
        },
        Button {
            id: again
            objectName: "againButton"
            visible: dialog.over && Security.keyAgain(dialog.problemKind)
            kind: "accent"
            text: "Try again"
            onClicked: dialog.tryAgain()
        },
        Button {
            objectName: "continueButton"
            visible: dialog.asksPin
            enabled: pin.length > 0
            kind: "accent"
            key: "Enter"
            text: "Continue"
            onClicked: dialog.givePin()
        }
    ]
}
