import QtQuick
import AsyaConnect

// The first vault (`welcome.png`).
VaultDialog {
    id: dialog

    needsOpen: false
    byVault: true
    wide: Theme.dialogWide
    iconPath: Icons.terminal
    title: "Create your vault"
    text: "Connections are plain files you can share. Passwords and keys go into a vault only you can open."
    first: fresh.field
    problem: fresh.error === "" ? problemText : ""

    onAccepted: {
        if (!fresh.ready || busy)
            return
        ask(unlocks.checked ? Vault.createWithKeyring(fresh.field) : Vault.create(fresh.field))
    }
    onEnded: (action, kind) => { if (kind === "") host.close() }

    NewPassword {
        id: fresh
        width: parent.width
        enabled: !dialog.busy
        label: "Vault password"
        repeatLabel: "Repeat the password"
        error: dialog.wrong(["emptyPassword", "passwordTooShort", "notText"])
    }
    CheckBox {
        id: unlocks
        objectName: "unlocksByItself"
        width: parent.width
        visible: Vault.hasCredentialStore
        enabled: !dialog.busy
        text: "Unlock automatically when I log in"
        hint: Security.keyringPlace + " Whoever can use your account here can then open the vault."
        onClicked: checked = !checked
    }
    Note {
        width: parent.width
        tone: "warn"
        text: "Forget this password and nobody can open the vault, not even Asya Connect."
    }
    leading: Button {
        kind: "flat"
        text: "Not now"
        onClicked: dialog.rejected()
    }
    buttons: Button {
        objectName: "createButton"
        kind: "accent"
        key: "Enter"
        text: dialog.busy ? "Creating…" : "Create vault"
        enabled: fresh.ready || dialog.busy
        waiting: dialog.busy
        onClicked: dialog.accepted()
    }
}
