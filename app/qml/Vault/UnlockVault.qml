import QtQuick
import AsyaConnect

// The vault is locked (`unlock.png`). The password opens it, or a security key when it has one. Escape puts
// the question away: connections and open sessions need no vault.
VaultDialog {
    id: dialog

    needsOpen: false
    byVault: true
    wide: Theme.dialogNarrow
    iconPath: Icons.lock
    title: "The vault is locked"
    text: Vault.lockedText
    first: field
    problem: form.error === "" ? problemText : ""

    function open() {
        if (!busy)
            ask(Vault.openWithPassword(field))
    }
    onAccepted: open()
    onEnded: (action, kind, text) => {
        if (kind === "")
            host.close()
        else if (Security.isTrouble(kind))
            host.show("trouble", { kind: kind, why: text })
        else
            field.forceActiveFocus(Qt.TabFocusReason)
    }

    FormField {
        id: form
        width: parent.width
        label: "Vault password"
        error: dialog.wrong(["wrongPassword", "emptyPassword", "notText"])
        SecretField {
            id: field
            objectName: "vaultPassword"
            width: parent.width
            name: "Vault password"
            placeholderText: "Vault password"
            about: form.about
            invalid: form.error !== ""
            readOnly: dialog.busy
        }
    }
    Button {
        objectName: "securityKeyButton"
        width: parent.width
        visible: Vault.keyNames.length > 0
        iconPath: Icons.usbkey
        text: "Use the security key"
        waiting: dialog.busy
        onClicked: dialog.ask(Vault.openWithSecurityKey())
    }
    Button {
        objectName: "keyringButton"
        width: parent.width
        visible: Vault.keyringOpens && Vault.hasCredentialStore
        iconPath: Icons.key
        text: "Use this computer's key"
        waiting: dialog.busy
        onClicked: dialog.ask(Vault.openWithKeyring())
    }
    leading: Button {
        kind: "flat"
        text: "Change the lock settings"
        onClicked: dialog.host.openLockSettings()
    }
    buttons: Button {
        objectName: "unlockButton"
        kind: "accent"
        key: "Enter"
        text: dialog.busy ? "Unlocking…" : "Unlock"
        waiting: dialog.busy
        onClicked: dialog.open()
    }
}
