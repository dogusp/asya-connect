pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Templates as T
import AsyaConnect

// Everything that stands over the window: the settings, one dialog over them, and the in-window message,
// which stays reachable above both. It dims what is under it, keeps the focus in the topmost, and gives it
// back to where it was. It lies under the title bar's buttons, so the window can be moved and closed all
// the time.
//
// The vault asks for a dialog of its own (`Security.vaultAsks`): that one comes by itself when nothing else
// is open, and comes back only after something changed once the user put it away.
Item {
    id: host

    // The height of the title bar, which stays free.
    property real barHeight: 0
    // Where the message stands while nothing is over the window.
    property real messageBottom: 0
    property real messageCenter: width / 2
    property real messageRoom: width

    // The page "Allowed on this computer" is asked for; it comes with the sessions.
    signal allowedAsked()

    readonly property bool modal: settings !== null || dialog !== null
    property Item settings: null
    property Item dialog: null
    property string shown
    // Has the focus once everything is closed.
    property Item before: null
    property bool beforeVisible: false
    property Item beforeDialog: null

    readonly property string asked: Security.vaultAsks(Vault.state, Vault.changedOnDisk, Vault.oldCopies.length > 0, Vault.unsaved)
    property string putAside
    // What the last change was, and why it was not saved, for the question about it.
    property string lastAction
    property string lastProblem
    // The security key that was removed last, for the question about older copies.
    property string removedKey

    readonly property var kinds: ({
        create: create, unlock: unlock, trouble: trouble, changedOnDisk: changedOnDisk, stillOpen: stillOpen,
        saveUnknown: saveUnknown, key: key, password: password, changePassword: changePassword,
        resetPassword: resetPassword, addKey: addKey, renameKey: renameKey, olderCopies: olderCopies,
        deleteCopies: deleteCopies, allowWeaker: allowWeaker, credential: credential,
        renameCredential: renameCredential, exportCredentials: exportCredentials,
        importFile: importFile, importList: importList
    })

    // ---- Showing and closing ------------------------------------------------------------------

    function remember() {
        if (modal)
            return
        before = Window.activeFocusItem
        beforeVisible = before !== null && (before.visualFocus === true || before.keyboardFocus === true)
    }

    // Shows the dialog `name` in place of the one that is open.
    function show(name, facts) {
        remember()
        if (!dialog)
            beforeDialog = settings ? Window.activeFocusItem : null
        drop()
        shown = name
        dialog = kinds[name].createObject(holder, Object.assign({ host: host }, facts ?? {}))
        enter(dialog)
    }

    function openSettings(page) {
        if (!settings) {
            remember()
            settings = settingsWindow.createObject(settingsHolder, { host: host })
        }
        if (page)
            settings.page = page
        if (!dialog)
            enter(settings)
    }

    // Closes the dialog. What the vault asked for with it is put away.
    function close() {
        if (shown === asked)
            putAside = asked
        drop()
        if (settings) {
            if (beforeDialog && inside(beforeDialog, settings) && beforeDialog.visible && beforeDialog.enabled)
                beforeDialog.forceActiveFocus(Qt.TabFocusReason)
            else
                enter(settings)
        } else {
            giveBack()
        }
        look()
    }

    // From the unlock dialog, which waits in the status bar meanwhile.
    function openLockSettings() {
        close()
        openSettings("security")
    }

    // The system's dialog first, and then the password of the file that was chosen.
    property int importing: 0
    function importCredentials() {
        importing = Vault.chooseImportFile()
    }

    function closeSettings() {
        if (!settings)
            return
        wipe(settings)
        settings.destroy()
        settings = null
        if (!dialog)
            giveBack()
    }

    function drop() {
        if (!dialog)
            return
        wipe(dialog)
        dialog.leaving()
        dialog.visible = false
        dialog.destroy()
        dialog = null
        shown = ""
    }

    function giveBack() {
        if (before && before.visible)
            before.forceActiveFocus(beforeVisible ? Qt.TabFocusReason : Qt.OtherFocusReason)
        else
            host.forceActiveFocus(Qt.OtherFocusReason)
        before = null
    }

    // What was typed into the secret fields goes before they do.
    function wipe(item) {
        if (item.isSecret === true)
            Security.wipe(item)
        for (const child of item.children)
            wipe(child)
    }

    // Shows what the vault asks for, when nothing else is open.
    function look() {
        if (asked !== "" && asked !== putAside && !dialog && !Vault.busy && Vault.keyStage === "")
            show(asked)
    }

    function tellNotices() {
        for (const notice of Vault.notices) {
            const offer = Security.noticeOffer(notice, Vault.replacedCredentials)
            Tree.tellUser(notice, offer[0] ?? "", offer[1] ?? "")
        }
        if (Vault.notices.length > 0)
            Vault.dismissNotices()
    }

    // The user wants to see it, also after it was put away.
    function lookAgain() {
        putAside = ""
        look()
    }

    onAskedChanged: {
        putAside = ""
        // One that no longer fits goes; while its own request runs it sees to that itself.
        if (dialog && shown !== asked && dialog.byVault === true && !(dialog.request > 0))
            close()
        Qt.callLater(look)
    }
    Component.onCompleted: Qt.callLater(look)

    Connections {
        target: Vault
        function onBusyChanged() { Qt.callLater(host.look) }
        function onStateChanged() {
            // Nothing of an open vault stays on the screen once it is locked.
            if (Vault.state !== "open" && host.dialog && host.dialog.needsOpen === true)
                host.close()
        }
        function onFinished(request, action, kind, text) {
            if (host.importing > 0 && request === host.importing) {
                host.importing = 0
                if (kind === "")
                    host.show("importFile")
                else
                    Tree.tellUser(text, "", "")
            }
            // What is done without a dialog of its own says itself why it did not go.
            if (kind !== "" && ["removeCredential", "undoRemove", "undoImport", "retryKeyring"].includes(action))
                Tree.tellUser(text, "", "")
            if (kind === "" || kind === "notSaved") {
                if (action !== "save" || kind !== "")
                    host.lastProblem = text
                if (action !== "save")
                    host.lastAction = action
            }
            Security.look()
        }
        // What an opening or a change has to tell: one after the other.
        function onNoticesChanged() {
            // Once the other properties are there too.
            Qt.callLater(host.tellNotices)
        }
        function onRemovedCredentialChanged() {
            if (Vault.removedCredential !== "")
                Tree.tellUser(Vault.removedText, "Undo", "undoRemove")
        }
        // A conversation with a security key has said what is to be done: its steps take the dialog's place.
        function onKeyStageChanged() {
            if (Vault.keyStage !== "" && Vault.keyStage !== "working" && host.shown !== "key")
                host.show("key", { action: host.dialog?.keyAction ?? "open", name: host.dialog?.keyName ?? "" })
        }
    }

    Connections {
        target: Tree
        function onOfferTaken(word) {
            if (word === "retryKeyring")
                Vault.retryKeyring()
            else if (word === "undoRemove")
                Vault.undoRemove()
            else if (word === "undoImport")
                Vault.undoImport()
            else if (word === "forbidWeakerIsolation")
                Security.allowWeaker(false)
            else if (word === "addKey")
                host.show("addKey")
        }
        // Without its message nothing can be put back, so nothing of it is kept in memory.
        function onOfferDropped(word) {
            if (word === "undoRemove")
                Vault.forgetRemoved()
            else if (word === "undoImport")
                Vault.forgetReplaced()
        }
    }

    // ---- The focus ----------------------------------------------------------------------------

    readonly property Item topmost: dialog ?? settings

    function inside(item, ancestor) {
        for (let at = item; at; at = at.parent)
            if (at === ancestor)
                return true
        return false
    }

    function enter(item) {
        const first = item.first
        if (first && first.visible && first.enabled)
            first.forceActiveFocus(Qt.TabFocusReason)
        else
            firstIn().forceActiveFocus(Qt.TabFocusReason)
    }
    function firstIn() {
        const guard = dialog ? dialogGuard : settingsGuard
        const item = guard.nextItemInFocusChain(true)
        return item && item !== endGuard ? item : topmost
    }

    Connections {
        target: host.Window.window
        // Whatever takes the focus away from what is on top (a button that vanished, a click): it comes back.
        function onActiveFocusItemChanged() { Qt.callLater(host.keep) }
    }
    function keep() {
        if (!modal || !Window.window || !Window.window.active)
            return
        const item = Window.activeFocusItem
        if (item && (inside(item, topmost) && item !== topmost || inside(item, message) || inside(item, host.T.Overlay.overlay)
                     || item === settingsGuard || item === dialogGuard || item === endGuard))
            return
        enter(topmost)
    }

    component Guard: Item {
        Accessible.ignored: true
        width: 1
        height: 1
        activeFocusOnTab: visible
    }

    // ---- What is drawn ------------------------------------------------------------------------

    component Veil: Item {
        id: veil
        // What stays free of it for the pointer, at the top.
        property real free: 0
        anchors.fill: parent
        Accessible.ignored: true
        Repeater {
            model: [Theme.tint, Theme.scrim]
            Rectangle {
                required property color modelData
                anchors.fill: parent
                radius: Shell.framed ? Theme.windowRadius : 0
                color: modelData
            }
        }
        MouseArea {
            anchors.fill: parent
            anchors.topMargin: veil.free
            acceptedButtons: Qt.AllButtons
            hoverEnabled: true
            onWheel: (wheel) => wheel.accepted = true
        }
    }

    Veil { visible: host.settings !== null; free: host.barHeight }
    Guard {
        id: settingsGuard
        visible: host.settings !== null && host.dialog === null
        // Backwards from the first: to the last.
        onActiveFocusChanged: if (activeFocus) endGuard.nextItemInFocusChain(false).forceActiveFocus(Qt.BacktabFocusReason)
    }
    Item {
        id: settingsHolder
        anchors.fill: parent
        anchors.topMargin: host.barHeight
    }
    Veil { visible: host.dialog !== null; free: host.barHeight }
    Guard {
        id: dialogGuard
        visible: host.dialog !== null
        onActiveFocusChanged: if (activeFocus) endGuard.nextItemInFocusChain(false).forceActiveFocus(Qt.BacktabFocusReason)
    }
    Item {
        id: holder
        anchors.fill: parent
        // The window's own buttons are never covered.
        anchors.topMargin: host.barHeight
    }
    MessageBar {
        id: message
        objectName: "message"
        anchors { bottom: parent.bottom; bottomMargin: host.modal ? Theme.messageMargin : host.messageBottom }
        x: (host.modal ? host.width / 2 : host.messageCenter) - width / 2
        width: Math.min(implicitWidth, (host.modal ? host.width : host.messageRoom) - 2 * Theme.space16)
    }
    Guard {
        id: endGuard
        visible: host.modal
        onActiveFocusChanged: if (activeFocus) host.firstIn().forceActiveFocus(Qt.TabFocusReason)
    }

    // ---- The dialogs --------------------------------------------------------------------------

    Component { id: settingsWindow; SettingsWindow { anchors.centerIn: parent } }
    Component { id: create; CreateVault { anchors.centerIn: parent } }
    Component { id: unlock; UnlockVault { anchors.centerIn: parent } }
    Component { id: trouble; VaultTrouble { anchors.centerIn: parent } }
    Component { id: changedOnDisk; VaultChanged { anchors.centerIn: parent } }
    Component { id: stillOpen; StillOpen { anchors.centerIn: parent } }
    Component { id: saveUnknown; VaultNotSaved { anchors.centerIn: parent } }
    Component { id: key; KeySteps { anchors.centerIn: parent } }
    Component { id: password; PasswordQuestion { anchors.centerIn: parent } }
    Component { id: changePassword; ChangePassword { anchors.centerIn: parent } }
    Component { id: resetPassword; ResetPassword { anchors.centerIn: parent } }
    Component { id: addKey; AddKey { anchors.centerIn: parent } }
    Component { id: renameKey; RenameKey { anchors.centerIn: parent } }
    Component { id: olderCopies; OlderCopies { anchors.centerIn: parent } }
    Component { id: deleteCopies; DeleteCopies { anchors.centerIn: parent } }
    Component { id: allowWeaker; AllowWeaker { anchors.centerIn: parent } }
    Component { id: credential; EditCredential { anchors.centerIn: parent } }
    Component { id: renameCredential; RenameCredential { anchors.centerIn: parent } }
    Component { id: exportCredentials; ExportCredentials { anchors.centerIn: parent } }
    Component { id: importFile; ImportFile { anchors.centerIn: parent } }
    Component { id: importList; ImportList { anchors.centerIn: parent } }
}
