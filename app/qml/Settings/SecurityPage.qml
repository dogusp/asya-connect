pragma ComponentBehavior: Bound
import QtQuick
import AsyaConnect

// Settings, Security (`settings-security.png`): what opens the vault, when it locks, how well a session is
// locked in, and the way to what was allowed on this computer.
SettingsPage {
    id: page

    required property var host
    readonly property bool open: Vault.state === "open"

    title: "Security"
    Component.onCompleted: Security.look()

    // ---- The vault ----------------------------------------------------------------------------

    Column {
        width: parent.width
        spacing: Theme.space8
        Label {
            width: parent.width
            text: "Your vault"
            style: Theme.bodyStrong
            Accessible.role: Accessible.Heading
        }
        Label {
            objectName: "vaultFile"
            width: parent.width
            visible: text !== ""
            wrapMode: Text.WrapAnywhere
            style: Theme.mono
            color: Theme.soft
            text: Security.vaultFile
        }
        Label {
            objectName: "vaultFacts"
            width: parent.width
            visible: page.open
            style: Theme.small
            color: Theme.soft
            text: Security.vaultFacts(Credentials.total, Security.vaultSaved)
        }
    }

    Card {
        objectName: "closedCard"
        width: parent.width
        height: closed.height
        visible: !page.open
        SettingsRow {
            id: closed
            first: true
            title: Security.vaultStatus(Vault.state, false)
            text: Vault.state === "none" ? "You have no vault yet." : Vault.state === "locked" ? "Unlock it to change what opens it." : Vault.troubleText
            Button {
                objectName: "openVault"
                small: true
                visible: Vault.state !== "reading" && Vault.state !== "locking"
                text: Vault.state === "none" ? "Create a vault…" : Vault.state === "locked" ? "Unlock…" : "Show…"
                onClicked: page.host.lookAgain()
            }
        }
    }

    Card {
        objectName: "vaultCard"
        width: parent.width
        height: ways.height
        visible: page.open
        Column {
            id: ways
            width: parent.width
            SettingsRow {
                objectName: "passwordRow"
                first: true
                title: "Password"
                text: Vault.passwordReminder !== "" ? Vault.passwordReminder : "Always works, and is the only way back if the others are lost."
                Button {
                    objectName: "checkPassword"
                    small: true
                    text: "Check…"
                    onClicked: page.host.show("password", { task: "check" })
                }
                Button {
                    objectName: "changePassword"
                    small: true
                    text: "Change…"
                    onClicked: page.host.show("changePassword")
                }
            }
            SettingsRow {
                id: keyringRow
                objectName: "keyringRow"
                title: "This computer"
                text: Vault.keyringWaits ? "This computer's credential store didn't take the change yet." : Security.keyringText(Vault.hasCredentialStore, Vault.keyringOpens)
                Button {
                    objectName: "retryKeyring"
                    small: true
                    visible: Vault.keyringWaits
                    text: "Try again"
                    onClicked: Vault.retryKeyring()
                }
                Button {
                    objectName: "setUpAgain"
                    small: true
                    visible: Vault.keyringOpens && !Vault.keyringWaits && Vault.hasCredentialStore
                    kind: "flat"
                    text: "Set it up again…"
                    onClicked: page.host.show("password", { task: "setUpKeyringAgain" })
                }
                Switch {
                    objectName: "keyringSwitch"
                    anchors.verticalCenter: parent.verticalCenter
                    text: "This computer opens the vault"
                    hint: keyringRow.text
                    checked: Vault.keyringOpens
                    // Without a store it can only be turned off.
                    enabled: Vault.hasCredentialStore || Vault.keyringOpens
                    onClicked: page.host.show("password", { task: Vault.keyringOpens ? "turnOffKeyring" : "turnOnKeyring" })
                }
            }
            SettingsRow {
                objectName: "keyRow"
                title: Vault.keyIds.length > 1 ? "Security keys" : "Security key"
                text: Vault.keyIds.length === 0 ? "None. A FIDO2 key can open the vault instead of the password." : ""
                Button {
                    objectName: "addKey"
                    small: true
                    text: "Add a key…"
                    onClicked: page.host.show("addKey")
                }
            }
            Repeater {
                model: Vault.keyIds
                Item {
                    id: one
                    required property int index
                    required property string modelData
                    readonly property string name: Vault.keyNames[index] ?? ""
                    width: ways.width
                    height: Theme.fieldHeight + Theme.space4
                    Label {
                        anchors { left: parent.left; leftMargin: Theme.space16; right: more.left; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
                        color: Theme.soft
                        text: Security.keyText(one.name, Vault.keyDates[one.index] ?? "")
                    }
                    IconButton {
                        id: more
                        objectName: "keyMenu"
                        anchors { right: parent.right; rightMargin: Theme.space16; verticalCenter: parent.verticalCenter }
                        iconPath: Icons.more
                        text: "More about " + one.name
                        onClicked: keyMenu.popup(more, 0, more.height)
                    }
                    Menu {
                        id: keyMenu
                        MenuItem {
                            text: "Rename…"
                            onTriggered: Qt.callLater(page.host.show, "renameKey", { keyId: one.modelData, old: one.name })
                        }
                        MenuItem {
                            text: "Remove…"
                            destructive: true
                            onTriggered: Qt.callLater(page.host.show, "password", { task: "removeKey", keyId: one.modelData, keyName: one.name })
                        }
                    }
                }
            }
            SettingsRow {
                objectName: "olderRow"
                visible: Vault.olderPaths.length > 0
                title: "Older copies"
                text: Security.olderSummary(Vault.olderSizes)
                Button {
                    objectName: "showCopies"
                    small: true
                    text: "Show"
                    onClicked: page.host.show("olderCopies")
                }
            }
        }
    }

    // ---- Locking ------------------------------------------------------------------------------

    Note {
        width: parent.width
        visible: Security.held !== ""
        tone: "warn"
        text: Security.held
    }
    Flow {
        id: locking
        width: parent.width
        spacing: Theme.space24
        readonly property real half: Math.max((width - spacing) / 2, Theme.paneWidth)
        FormField {
            width: Math.min(locking.half, locking.width)
            label: "Lock the vault"
            hint: "Open sessions keep running."
            Choice {
                objectName: "lockAfter"
                width: parent.width
                name: "Lock the vault"
                texts: Security.lockChoices
                current: Security.lockChoice
                enabled: Security.held === ""
                onChosen: (index) => Security.chooseLock(index)
            }
        }
        Item {
            width: Math.min(locking.half, locking.width)
            height: lines.height + Theme.space24
            Switch {
                id: withScreen
                objectName: "lockWithScreen"
                y: Theme.space24
                text: "Lock the vault when the screen locks or the computer sleeps"
                hint: Security.screenText + " " + Security.sleepText
                checked: Security.lockWithScreen
                enabled: Security.held === ""
                onClicked: Security.setLockWithScreen(!Security.lockWithScreen)
            }
            Column {
                id: lines
                anchors { left: withScreen.right; leftMargin: Theme.space12; right: parent.right; top: withScreen.top }
                spacing: Theme.space4
                Label {
                    Accessible.ignored: true
                    width: parent.width
                    wrapMode: Text.Wrap
                    text: "When the screen locks or the computer sleeps"
                }
                StateLine {
                    objectName: "screenLine"
                    width: parent.width
                    visible: text !== ""
                    kind: Security.screenKind
                    text: Security.screenText
                }
                StateLine {
                    objectName: "sleepLine"
                    width: parent.width
                    visible: text !== ""
                    kind: Security.sleepKind
                    text: Security.sleepText
                }
            }
        }
    }

    // ---- The sessions -------------------------------------------------------------------------

    Label {
        width: parent.width
        text: "Session isolation"
        style: Theme.bodyStrong
        Accessible.role: Accessible.Heading
    }
    IsolationCard {
        objectName: "isolationCard"
        width: parent.width
        onAllowAsked: page.host.show("allowWeaker")
    }
    Note {
        width: parent.width
        visible: Security.programsWarning !== ""
        tone: "warn"
        text: Security.programsWarning
    }

    // ---- What was allowed ---------------------------------------------------------------------

    Column {
        objectName: "allowedSection"
        width: parent.width
        spacing: Theme.space8
        // Its page comes with the sessions; until something can be allowed there is nothing to lead to.
        visible: Security.allowed !== ""
        Label {
            width: parent.width
            text: "Allowed on this computer"
            style: Theme.bodyStrong
            Accessible.role: Accessible.Heading
        }
        Card {
            width: parent.width
            height: allowed.height
            SettingsRow {
                id: allowed
                first: true
                title: Security.allowed
                Button {
                    objectName: "showAllowed"
                    small: true
                    text: "Show"
                    onClicked: page.host.allowedAsked()
                }
            }
        }
    }
}
