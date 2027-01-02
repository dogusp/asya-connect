pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Templates as T
import AsyaConnect

// Settings, Credentials (`credentials.png`): what is in the vault, and what can be done with the one that is
// chosen. No secret is shown.
FocusScope {
    id: page

    required property var host
    readonly property bool open: Vault.state === "open"
    readonly property Item row: list.currentItem
    readonly property bool wideEnough: width >= 2 * Theme.credentialList
    // The name of the one that is shown, whatever the list does meanwhile.
    readonly property string name: row ? row.name : ""

    Accessible.role: Accessible.Pane
    Accessible.name: "Credentials"

    function showCurrent() {
        if (open && name !== "")
            Vault.showCredential(name)
    }
    onNameChanged: showCurrent()
    onOpenChanged: showCurrent()
    Component.onDestruction: {
        Vault.closeEditor()
        Credentials.setFilter("")
    }

    Connections {
        target: page.host
        // The editor forgot what was shown when it closed.
        function onShownChanged() {
            if (page.host.shown === "")
                page.showCurrent()
            else if (page.host.shown === "exportCredentials")
                // Everything can be chosen there.
                search.clear()
        }
    }

    Label {
        id: heading
        anchors { left: parent.left; leftMargin: Theme.dialogPaddingVertical; verticalCenter: add.verticalCenter }
        text: "Credentials"
        style: Theme.titleL
        Accessible.role: Accessible.Heading
    }
    Button {
        id: add
        objectName: "addCredential"
        anchors { right: parent.right; rightMargin: Theme.dialogPaddingVertical; top: parent.top; topMargin: Theme.space16 }
        kind: "accent"
        text: "Add credential"
        enabled: page.open
        onClicked: page.host.show("credential", { task: "add" })
    }
    Button {
        id: bring
        objectName: "importCredentials"
        anchors { right: add.left; rightMargin: Theme.space8; verticalCenter: add.verticalCenter }
        text: Shell.dialogOpen ? "Stop waiting" : "Import…"
        enabled: page.open
        onClicked: Shell.dialogOpen ? Shell.giveUpDialog() : page.host.importCredentials()
    }
    TextField {
        id: search
        objectName: "searchCredentials"
        anchors { left: heading.right; leftMargin: Theme.space16; right: bring.left; rightMargin: Theme.space8; verticalCenter: add.verticalCenter }
        iconPath: Icons.search
        placeholderText: "Search"
        name: "Search the credentials"
        enabled: page.open
        onTextChanged: Credentials.setFilter(text)
        Component.onCompleted: Credentials.setFilter("")
        Keys.onDownPressed: list.forceActiveFocus(Qt.TabFocusReason)
        Keys.onEscapePressed: (event) => {
            if (text !== "")
                clear()
            else
                event.accepted = false
        }
    }

    // ---- Nothing to show ----------------------------------------------------------------------

    Column {
        objectName: "nothing"
        anchors.centerIn: parent
        width: Math.min(Theme.dialogNarrow, parent.width - 2 * Theme.space24)
        spacing: Theme.space12
        visible: !page.open || list.count === 0
        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            style: Theme.body
            color: Theme.soft
            text: !page.open ? (Vault.state === "none" ? "You have no vault yet." : Vault.state === "locked" ? "The vault is locked." : Vault.troubleText)
                : search.text !== "" ? "No credential matches what you typed."
                : "No credentials yet. A connection can use one by its name, or ask each time."
        }
        Button {
            objectName: "openVault"
            anchors.horizontalCenter: parent.horizontalCenter
            visible: !page.open && Vault.state !== "reading" && Vault.state !== "locking"
            text: Vault.state === "none" ? "Create a vault…" : Vault.state === "locked" ? "Unlock…" : "Show…"
            onClicked: page.host.lookAgain()
        }
    }

    // ---- The list -----------------------------------------------------------------------------

    Card {
        id: listCard
        anchors { left: parent.left; leftMargin: Theme.dialogPaddingVertical; top: add.bottom; topMargin: Theme.space16; bottom: parent.bottom; bottomMargin: Theme.dialogPaddingVertical }
        width: page.wideEnough ? Theme.credentialList : (page.width - 2 * Theme.dialogPaddingVertical) * 0.4
        visible: page.open && list.count > 0
        color: Theme.pane

        ListView {
            id: list
            objectName: "credentialList"
            anchors { fill: parent; margins: Theme.outline }
            clip: true
            model: Credentials
            activeFocusOnTab: true
            boundsBehavior: Flickable.StopAtBounds
            highlightFollowsCurrentItem: true
            highlightMoveDuration: 0
            Accessible.role: Accessible.List
            Accessible.name: "Credentials"
            T.ScrollBar.vertical: ScrollBar { Accessible.name: "Credentials" }

            onCountChanged: if (currentIndex < 0 && count > 0) currentIndex = 0
            Keys.onPressed: (event) => {
                if (event.key === Qt.Key_Home)
                    currentIndex = 0
                else if (event.key === Qt.Key_End)
                    currentIndex = count - 1
                else if (event.key === Qt.Key_Delete && event.modifiers === Qt.NoModifier)
                    removeButton.click()
                else if (event.key === Qt.Key_F2)
                    renameButton.click()
                else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter)
                    edit.click()
                else
                    return
                event.accepted = true
            }

            delegate: Item {
                id: one
                required property int index
                required property string credentialId
                required property string name
                required property string kind
                required property string kindText
                required property string user
                readonly property bool on: ListView.isCurrentItem

                width: list.width
                height: lines.height + 2 * Theme.space10

                Accessible.role: Accessible.ListItem
                Accessible.name: name + ", " + kindText + (user !== "" ? ", " + user : "")
                Accessible.selectable: true
                Accessible.selected: on
                Accessible.focused: on && list.activeFocus
                Accessible.onPressAction: list.currentIndex = index

                Rectangle {
                    anchors.fill: parent
                    color: one.on ? (list.activeFocus ? Theme.sel : Theme.seli) : hover.hovered ? Theme.seli : Theme.transparent
                    border.width: Theme.more && one.on ? Theme.outline : 0
                    border.color: Theme.accent
                }
                Rectangle {
                    visible: one.on
                    width: Theme.selectionBar
                    height: parent.height
                    color: Theme.accent
                }
                Column {
                    id: lines
                    anchors { left: parent.left; leftMargin: Theme.space12; right: parent.right; rightMargin: Theme.space12; verticalCenter: parent.verticalCenter }
                    Label { Accessible.ignored: true; width: parent.width; text: one.name; style: Theme.mono }
                    Label {
                        Accessible.ignored: true
                        width: parent.width
                        text: one.user !== "" ? one.kindText + " · " + one.user : one.kindText
                        style: Theme.small
                        color: Theme.soft
                    }
                }
                Separator { anchors { left: parent.left; right: parent.right; bottom: parent.bottom } }
                FocusRing { radius: 0; visible: one.on && list.activeFocus }
                HoverHandler { id: hover }
                TapHandler {
                    onTapped: {
                        list.currentIndex = one.index
                        list.forceActiveFocus(Qt.MouseFocusReason)
                    }
                }
            }
        }
    }

    // ---- The one that is chosen ---------------------------------------------------------------

    component Fact: Item {
        id: fact
        property string label
        property alias value: says.text
        property alias mono: says.useMono
        property string copied
        width: parent ? parent.width : 0
        height: Math.max(says.height, copy.visible ? copy.height : 0) + Theme.space8
        Label {
            id: factLabel
            anchors.verticalCenter: parent.verticalCenter
            width: parent.width * 0.3
            text: fact.label
            color: Theme.muted
        }
        Label {
            id: says
            property bool useMono: false
            anchors { left: factLabel.right; right: copy.visible ? copy.left : parent.right; rightMargin: Theme.space8; verticalCenter: parent.verticalCenter }
            style: useMono ? Theme.mono : Theme.ui
            wrapMode: copy.visible ? Text.NoWrap : Text.Wrap
        }
        Button {
            id: copy
            anchors { right: parent.right; verticalCenter: parent.verticalCenter }
            visible: fact.copied !== ""
            small: true
            text: "Copy"
            Accessible.name: "Copy the " + fact.label.toLowerCase()
            onClicked: {
                Security.copyText(fact.value)
                Tree.tellUser(fact.copied, "", "")
            }
        }
    }

    Card {
        objectName: "credentialCard"
        anchors { left: listCard.right; leftMargin: Theme.space16; right: parent.right; rightMargin: Theme.dialogPaddingVertical; top: listCard.top; bottom: listCard.bottom }
        visible: listCard.visible && page.row !== null

        Flickable {
            anchors { left: parent.left; right: parent.right; top: parent.top; bottom: actions.top; margins: Theme.space16 }
            contentHeight: facts.height
            clip: true
            interactive: contentHeight > height
            boundsBehavior: Flickable.StopAtBounds
            Column {
                id: facts
                width: parent.width
                Item {
                    width: parent.width
                    height: Math.max(title.height, renameButton.height) + Theme.space8
                    Label {
                        id: title
                        objectName: "credentialTitle"
                        anchors { left: parent.left; right: renameButton.left; rightMargin: Theme.space12 }
                        text: page.name
                        style: Theme.titleS
                        wrapMode: Text.WrapAnywhere
                        Accessible.role: Accessible.Heading
                    }
                    Button {
                        id: renameButton
                        objectName: "renameCredential"
                        anchors.right: parent.right
                        small: true
                        text: "Rename"
                        onClicked: page.host.show("renameCredential", { old: page.name })
                    }
                }
                Fact { label: "Kind"; value: (page.row?.kindText ?? "") + (Vault.shownHasPassphrase && page.row?.kind === "sshKey" ? ", with passphrase" : "") }
                Fact { label: "Kept in"; value: "My vault on this computer" }
                Fact {
                    visible: page.row?.kind === "password" || page.row?.kind === "sshKey"
                    label: "User name"
                    value: page.row?.user !== "" ? (page.row?.user ?? "") + " (used when a connection gives none)" : "None"
                }
                Fact {
                    visible: Vault.shownPublicKey !== ""
                    label: "Public key"
                    mono: true
                    value: Vault.shownPublicKey
                    copied: "The public key was copied."
                }
                Fact { visible: Vault.shownKeyFile !== ""; label: "Key file"; mono: true; value: Vault.shownKeyFile }
                Fact { visible: Vault.shownNotes !== ""; label: "Notes"; value: Vault.shownNotes }
            }
        }
        Item {
            id: actions
            anchors { left: parent.left; right: parent.right; bottom: parent.bottom; margins: Theme.space16 }
            height: changes.height
            Flow {
                id: changes
                anchors { left: parent.left; right: removeButton.left; rightMargin: Theme.space8 }
                spacing: Theme.space8
                Button {
                    id: edit
                    objectName: "editCredential"
                    text: "Edit…"
                    onClicked: page.host.show("credential", { task: "edit", kind: page.row.kind, kindText: page.row.kindText, old: page.name, oldUser: page.row.user })
                }
                Button {
                    objectName: "replaceCredential"
                    text: page.row?.kind === "sshKey" ? "Replace key…" : "Replace…"
                    onClicked: page.host.show("credential", { task: "replace", kind: page.row.kind, kindText: page.row.kindText, old: page.name, oldUser: page.row.user })
                }
                Button {
                    objectName: "exportCredential"
                    text: "Export, encrypted…"
                    onClicked: page.host.show("exportCredentials", { chosen: Object.fromEntries([[page.row.credentialId, true]]) })
                }
            }
            Button {
                id: removeButton
                objectName: "deleteCredential"
                anchors { right: parent.right; bottom: parent.bottom }
                kind: "neg"
                key: "Delete"
                text: "Delete"
                onClicked: Vault.removeCredential(page.name)
            }
        }
    }
}
