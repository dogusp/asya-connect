import QtQuick
import AsyaConnect

NameQuestion {
    property string keyId

    title: "Rename the security key"
    onRenamed: (name) => ask(Vault.renameSecurityKey(keyId, name))
}
