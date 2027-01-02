import QtQuick
import QtTest
import AsyaConnect

// The dialogs of the vault and the settings over the window, with a real vault in a folder of its own. By its
// name this file comes after tst_vault_kept.qml, which needs a computer without a place for one. The functions
// run in the order of their names, and each goes on with the vault of the one before.
Item {
    id: root
    width: 1100
    height: 780

    readonly property string made: "a made-up horse for tests 7"

    MainView {
        id: view
        anchors.fill: parent
    }

    TestCase {
        name: "VaultScreens"
        when: windowShown

        readonly property Item host: findChild(view, "dialogs")

        SignalSpy { id: finished; target: Vault; signalName: "finished" }

        function part(name) {
            const found = findChild(host, name)
            verify(found, name + " is there")
            return found
        }
        function type(field, text) {
            field.forceActiveFocus(Qt.TabFocusReason)
            for (const letter of text)
                keyClick(letter)
        }
        function shows(name) {
            tryVerify(() => host.shown === name, 20000, name + " is shown, not " + host.shown)
            waitForRendering(view)
        }
        // The focus can't leave what is on top, in either direction.
        function focusStays() {
            for (const key of [Qt.Key_Tab, Qt.Key_Backtab]) {
                for (let i = 0; i < 25; ++i) {
                    keyClick(key)
                    const item = view.Window.activeFocusItem
                    verify(host.inside(item, host.topmost) || host.inside(item, findChild(view, "message")), "the focus is in " + item)
                }
            }
        }

        function initTestCase() {
            Tree.dismissMessage()
            // The first call in the process gives a computer without a place for a vault; it is another
            // file's when all of them run.
            verify(TestVault.keep())
            verify(TestVault.keep())
            tryVerify(() => Vault.state === "none", 10000)
        }

        function test_01_theFirstVaultIsMade() {
            shows("create")
            compare(host.dialog.Accessible.role, Accessible.Dialog)
            const password = part("newPassword")
            const repeat = part("repeatPassword")
            verify(password.activeFocus)
            verify(!part("unlocksByItself").visible, "this computer has no credential store")
            type(password, root.made)
            type(repeat, root.made + "x")
            verify(!part("createButton").enabled)
            keyClick(Qt.Key_Backspace)
            verify(part("createButton").enabled)
            focusStays()
            repeat.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Return)
            tryVerify(() => Vault.state === "open", 60000)
            shows("")
            compare(TestVault.leftBehind(), 0)
            compare(findChild(view, "vaultStatus").text, "Vault unlocked")
            compare(findChild(view, "vaultButton").Accessible.name, "Lock the vault")
        }

        function test_02_lockingAsksAndEscapePutsItAway() {
            keyClick("L", Shell.system === "macos" ? Qt.ControlModifier : Qt.ControlModifier | Qt.ShiftModifier)
            tryVerify(() => Vault.state === "locked", 10000)
            shows("unlock")
            verify(part("vaultPassword").activeFocus)
            verify(!part("securityKeyButton").visible)
            keyClick(Qt.Key_Escape)
            shows("")
            compare(findChild(view, "vaultStatus").text, "Vault locked")
            verify(findChild(view, "filter").enabled, "the rest needs no vault")
            mouseClick(findChild(view, "vaultStatus"))
            shows("unlock")
        }

        function test_03_aWrongPasswordIsSaidAtTheField() {
            const field = part("vaultPassword")
            type(field, "not this one")
            keyClick(Qt.Key_Return)
            tryVerify(() => host.dialog.problemKind === "wrongPassword", 60000)
            compare(field.length, 0)
            verify(field.activeFocus)
            compare(field.Accessible.description, "The password is wrong.")
            type(field, root.made)
            keyClick(Qt.Key_Return)
            tryVerify(() => Vault.state === "open", 60000)
            shows("")
        }

        function test_04_theSettingsOpenByKeyAndGiveTheFocusBack() {
            const filter = findChild(view, "filter")
            filter.forceActiveFocus(Qt.TabFocusReason)
            keyClick(",", Qt.ControlModifier)
            tryVerify(() => host.settings !== null)
            verify(part("pageList").activeFocus)
            compare(host.settings.page, "security")
            verify(!findChild(view, "menuButton").enabled)
            verify(findChild(view, "closeButton").enabled, "the window can be closed all the time")
            focusStays()
            part("pageList").forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Up)
            compare(host.settings.page, "credentials")
            keyClick(Qt.Key_Down)
            compare(host.settings.page, "security")
            keyClick(Qt.Key_Escape)
            tryVerify(() => host.settings === null)
            verify(filter.activeFocus)
        }

        function test_05_theSecurityPage() {
            host.openSettings("security")
            verify(part("vaultCard").visible)
            verify(!part("closedCard").visible)
            verify(!part("keyringSwitch").enabled, "there is no credential store")
            verify(!part("olderRow").visible)
            verify(!part("allowedSection").visible)
            verify(!part("allowRow").visible, "nothing keeps what would be allowed")
            compare(part("lockAfter").texts.length, Security.lockChoices.length)

            mouseClick(part("checkPassword"))
            shows("password")
            focusStays()
            type(part("vaultPassword"), root.made)
            keyClick(Qt.Key_Return)
            shows("")
            tryCompare(Tree, "messageText", "That is your vault's password.", 60000)
            verify(Vault.passwordConfirmed)
            verify(part("checkPassword").activeFocus || host.inside(view.Window.activeFocusItem, host.settings))
            Tree.dismissMessage()
        }

        function test_06_aForgottenPasswordWithoutAKey() {
            host.show("password", { task: "check" })
            mouseClick(part("forgotButton"))
            shows("resetPassword")
            compare(part("dialogTitle").text, "A forgotten password can't be replaced")
            verify(part("closeButton").activeFocus)
            keyClick(Qt.Key_Return)
            shows("")
        }

        function test_07_thePasswordIsChanged() {
            host.show("changePassword")
            verify(part("passwordNow").activeFocus)
            type(part("passwordNow"), root.made)
            type(part("newPassword"), root.made + " more")
            type(part("repeatPassword"), root.made + " more")
            keyClick(Qt.Key_Return)
            tryCompare(Tree, "messageText", "The vault password was changed.", 60000)
            tryVerify(() => host.shown !== "changePassword")
            if (host.shown === "stillOpen") {
                verify(part("keepButton").activeFocus)
                keyClick(Qt.Key_Return)
                shows("")
            }
            Tree.dismissMessage()
            compare(TestVault.leftBehind(), 0)
        }

        function test_08_aCredentialIsAdded() {
            host.settings.page = "credentials"
            waitForRendering(view)
            mouseClick(part("addCredential"))
            shows("credential")
            verify(part("credentialName").activeFocus)
            focusStays()
            type(part("credentialName"), "db-readonly")
            type(part("userName"), "readonly")
            const secret = part("secret")
            mouseClick(part("makeOne"))
            compare(secret.length, 20)
            compare(secret.echoMode, TextInput.Normal)
            secret.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Return)
            shows("")
            compare(Credentials.total, 1)
            tryCompare(part("credentialTitle"), "text", "db-readonly")
        }

        function test_09_theKindSaysWhatIsAsked() {
            host.show("credential", { task: "add" })
            const kinds = part("kinds")
            kinds.forceActiveFocus(Qt.TabFocusReason)
            type(part("secret"), "typed for a password")
            kinds.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Right)
            compare(host.dialog.kind, "sshKey")
            compare(part("secret").length, 0)
            verify(part("chooseKey").visible && part("userName").visible && !part("makeOne").visible)
            keyClick(Qt.Key_Right)
            verify(part("keyFile").visible && !part("userName").visible)
            keyClick(Qt.Key_Right)
            compare(part("secret").Accessible.name, "Token")
            type(part("credentialName"), "db-readonly")
            type(part("secret"), "made-up-token")
            keyClick(Qt.Key_Return)
            tryVerify(() => host.dialog.problemKind === "credentialName", 20000)
            verify(part("credentialName").activeFocus)
            verify(part("credentialName").invalid)
            keyClick(Qt.Key_Escape)
            shows("")
            compare(Credentials.total, 1)
        }

        function test_10_editingLeavesTheSecret() {
            mouseClick(part("editCredential"))
            shows("credential")
            verify(part("userName").activeFocus)
            verify(!part("secret").visible)
            part("userName").selectAll()
            type(part("userName"), "reader")
            type(part("notes"), "made up")
            mouseClick(part("saveButton"))
            shows("")
            tryCompare(Vault, "shownNotes", "made up")
            verify(findChild(host, "credentialList").currentItem.user === "reader")
        }

        function test_11_theSearch() {
            const search = part("searchCredentials")
            type(search, "nothing like it")
            compare(part("credentialList").count, 0)
            compare(Credentials.total, 1)
            verify(part("nothing").visible)
            keyClick(Qt.Key_Escape)
            verify(host.settings !== null, "Escape clears the search first")
            compare(part("credentialList").count, 1)
        }

        function test_12_anExportNeedsBothPasswords() {
            mouseClick(part("exportCredential"))
            shows("exportCredentials")
            compare(host.dialog.ids.length, 1)
            verify(!part("exportButton").enabled)
            type(part("newPassword"), "another made-up horse 9")
            type(part("repeatPassword"), "another made-up horse 9")
            verify(!part("exportButton").enabled)
            type(part("vaultPassword"), "x")
            verify(part("exportButton").enabled)
            const list = part("exportList")
            list.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Space)
            compare(host.dialog.ids.length, 0)
            verify(!part("exportButton").enabled)
            keyClick(Qt.Key_Escape)
            shows("")
        }

        function test_13_deletingOffersUndo() {
            part("credentialList").forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Delete)
            tryCompare(Credentials, "total", 0, 20000)
            tryCompare(Tree, "messageOffer", "Undo")
            const button = findChild(view, "offerButton")
            verify(button.visible)
            button.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Return)
            tryCompare(Credentials, "total", 1, 20000)
            compare(Vault.removedCredential, "")
            // Closed without Undo, it is gone from memory too.
            part("credentialList").forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Delete)
            tryCompare(Tree, "messageOffer", "Undo")
            Tree.dismissMessage()
            tryCompare(Vault, "removedCredential", "")
            compare(Credentials.total, 0)
        }

        function test_14_aQuestionOfAnOpenVaultGoesWhenItLocks() {
            host.show("credential", { task: "add" })
            type(part("secret"), "typed and not saved")
            Vault.lock()
            tryVerify(() => Vault.state === "locked", 10000)
            shows("unlock")
            compare(TestVault.leftBehind(), 0)
            keyClick(Qt.Key_Escape)
            shows("")
            verify(part("openVault").visible)
            host.closeSettings()
        }

        function test_15_troubleHasItsOwnWords() {
            host.show("trouble", { kind: "inUse", why: "Another Asya Connect of yours has the vault open." })
            compare(part("dialogTitle").text, "Your vault is open elsewhere")
            verify(part("againButton").activeFocus)
            host.show("trouble", { kind: "newer", why: "Update Asya Connect to open it." })
            verify(!part("againButton").visible)
            verify(part("goOnButton").activeFocus)
            keyClick(Qt.Key_Escape)
            shows("unlock")
        }

        function test_16_theStepsOfASecurityKey() {
            host.show("key", { action: "open", problemKind: "keyNotTouched", problemText: "Nobody touched the key." })
            compare(part("keyProblem").text, "Nobody touched the key.")
            verify(part("againButton").activeFocus)
            verify(part("usePassword").visible)
            host.show("key", { action: "addKey", name: "Blue", problemKind: "keyLocked", problemText: "The key has locked itself." })
            verify(!part("againButton").visible)
            verify(!part("usePassword").visible)
            host.show("key", { action: "open", problemKind: "keyNotAllowedByFlatpak", problemText: "Not allowed." })
            compare(part("dialogTitle").text, "Flatpak doesn't let Asya Connect see security keys")
            verify(!part("keyProblem").visible)
            mouseClick(part("usePassword"))
            shows("unlock")
        }

        function test_17_itFitsTheSmallestWindow() {
            root.width = Shell.minimumWidth
            root.height = Shell.minimumHeight
            waitForRendering(view)
            const dialog = host.dialog
            verify(dialog.width <= root.width && dialog.height <= root.height)
            host.close()
            host.openSettings("security")
            waitForRendering(view)
            const settings = host.settings
            verify(settings.width <= root.width && settings.height <= root.height)
            focusStays()
            host.closeSettings()
            root.width = 1100
            root.height = 780
        }

        function test_18_lightAndDark() {
            host.lookAgain()
            shows("unlock")
            for (const dark of [true, false]) {
                TestDesktop.setDark(dark)
                tryCompare(Theme, "dark", dark)
                waitForRendering(view)
                verify(!Qt.colorEqual(Theme.text, Theme.pane))
            }
        }
    }
}
