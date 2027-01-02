import QtQuick
import AsyaConnect

NameQuestion {
    title: "Rename the credential"
    mono: true
    hint: "Connections refer to it by its name. Those that use the old one ask when they connect."
    kinds: ["credentialName"]
    onRenamed: (name) => ask(Vault.renameCredential(old, name))
}
