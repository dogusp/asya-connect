import QtQuick
import QtTest
import AsyaConnect

// What is typed into a field for the vault leaves the field, whatever becomes of it. There is no vault
// behind `Vault` here (tests/vault.rs has one), and not even a keeper, which tst_vault_kept.qml gives it
// after this: nothing is opened, and no password is real.
Item {
    id: root
    width: 400
    height: 200

    Component {
        id: fieldComponent
        TextField {
            name: "Vault password"
        }
    }

    TestCase {
        name: "Vault"
        when: windowShown

        property var field: null

        SignalSpy {
            id: finished
            target: Vault
            signalName: "finished"
        }

        function init() {
            field = createTemporaryObject(fieldComponent, root)
            field.forceActiveFocus()
            tryCompare(field, "activeFocus", true)
            finished.clear()
        }

        // What the test before asked for is answered before the next one begins.
        function cleanup() {
            wait(0)
        }

        // The request `number` ends as it says, and after it was returned.
        function endsWith(number, action, kind) {
            verify(number !== 0)
            compare(finished.count, 0)
            tryCompare(finished, "count", 1)
            compare(finished.signalArguments[0][0], number)
            compare(finished.signalArguments[0][1], action)
            compare(finished.signalArguments[0][2], kind)
            finished.clear()
        }

        function type(text) {
            for (const letter of text)
                keyClick(letter)
            compare(field.text, text)
        }

        function test_nothingIsKnownYet() {
            compare(Vault.state, "reading")
            compare(Vault.busy, false)
            compare(Vault.keyStage, "")
            compare(Vault.keyNames.length, 0)
            compare(Vault.lossText, "")
        }

        function test_aPasswordLeavesItsField_data() {
            return [
                { tag: "shown", echo: TextInput.Normal },
                { tag: "hidden", echo: TextInput.Password },
            ]
        }

        function test_aPasswordLeavesItsField(data) {
            field.echoMode = data.echo
            type("madeup")
            Vault.openWithPassword(field)
            compare(field.text, "")
            // Nor can it be brought back.
            compare(field.canUndo, false)
            field.undo()
            compare(field.text, "")
            // It can be typed into again.
            type("again")
            Vault.answerPin(field)
            compare(field.text, "")
        }

        // Nobody else holds what was typed, so it is wiped. The test must not read it either: the script
        // engine would hold it.
        function test_whatWasTypedIsWiped_data() {
            return test_aPasswordLeavesItsField_data()
        }

        function test_whatWasTypedIsWiped(data) {
            field.echoMode = data.echo
            for (const letter of "madeup")
                keyClick(letter)
            compare(field.length, 6)
            const before = TestVault.leftBehind()
            Vault.openWithPassword(field)
            compare(field.length, 0)
            compare(TestVault.leftBehind(), before)
        }

        // Of each of them the user would wait for an answer.
        function test_withoutAKeeperThereIsAnAnswer() {
            const numbers = []
            for (const [ask, action] of [
                [() => Vault.create(field), "create"],
                [() => Vault.openWithKeyring(), "open"],
                [() => Vault.openWithSecurityKey(), "open"],
                [() => Vault.save(), "save"],
                [() => Vault.changePassword(field, field), "changePassword"],
                [() => Vault.answerPin(field), "answerPin"],
                [() => Vault.renameSecurityKey("id", "name"), "renameKey"],
                [() => Vault.removeCopies(), "removeCopies"],
                [() => Vault.createWithKeyring(field), "create"],
                [() => Vault.turnOnKeyring(field), "turnOnKeyring"],
                [() => Vault.saveOver(), "saveOver"],
                [() => Vault.removeOlder(["made-up"]), "removeCopies"],
                [() => Vault.addCredential("password", "web", "", "", field, ""), "addCredential"],
                [() => Vault.replaceCredential("web", "token", "", field, ""), "replaceSecret"],
                [() => Vault.changeUser("web", "operator"), "setUser"],
                [() => Vault.changeNotes("web", "notes"), "setNotes"],
                [() => Vault.renameCredential("web", "www"), "renameCredential"],
                [() => Vault.removeCredential("web"), "removeCredential"],
                [() => Vault.undoRemove(), "undoRemove"],
                [() => Vault.showCredential("web"), "showCredential"],
                [() => Vault.chooseKeyFile(), "takeKey"],
                [() => Vault.pasteKey(), "takeKey"],
                [() => Vault.chooseExportFile(), "chooseExport"],
                [() => Vault.exportCredentials(field, field, ["id"]), "export"],
                [() => Vault.exportAllCredentials(field, field), "export"],
                [() => Vault.chooseImportFile(), "chooseImport"],
                [() => Vault.readExport(field), "readExport"],
                [() => Vault.importCredentials(), "import"],
                [() => Vault.undoImport(), "undoImport"],
            ]) {
                const number = ask()
                endsWith(number, action, "unavailable")
                verify(!numbers.includes(number))
                numbers.push(number)
            }
        }

        // The field keeps it, and the script sees only what is said of it.
        function test_howStrongANewPasswordIs() {
            Vault.showStrength(field)
            compare(Vault.strengthWord, "")
            for (const letter of "abc")
                keyClick(letter)
            Vault.showStrength(field)
            compare(Vault.strengthParts, 0)
            compare(Vault.strengthWord, "Too short")
            verify(Vault.strengthHint !== "")
            compare(field.length, 3)
            const before = TestVault.leftBehind()
            Vault.create(field)
            compare(TestVault.leftBehind(), before)
            Vault.showStrength(null)
            compare(Vault.strengthWord, "")
            compare(Vault.strengthHint, "")
        }

        function test_bothPasswordsLeaveTheirFields() {
            const next = createTemporaryObject(fieldComponent, root)
            field.text = "old"
            next.text = "new"
            Vault.changePassword(field, next)
            compare(field.text, "")
            compare(next.text, "")
        }

        function test_twoFieldsAreCompared() {
            const repeat = createTemporaryObject(fieldComponent, root)
            field.echoMode = TextInput.Password
            repeat.echoMode = TextInput.Password
            compare(Vault.sameText(field, repeat), true)
            field.text = "made up"
            compare(Vault.sameText(field, repeat), false)
            repeat.text = "made uq"
            compare(Vault.sameText(field, repeat), false)
            repeat.text = "made up"
            compare(Vault.sameText(field, repeat), true)
            // Both keep what was typed.
            compare(field.text, "made up")
            compare(repeat.text, "made up")
            compare(Vault.sameText(field, null), false)
        }

        function test_aSecretLeavesItsField_data() {
            return [
                { tag: "add", ask: field => Vault.addCredential("token", "web", "", "", field, "") },
                { tag: "replace", ask: field => Vault.replaceCredential("web", "token", "", field, "") },
                { tag: "keyring", ask: field => Vault.turnOnKeyring(field) },
                { tag: "new vault", ask: field => Vault.createWithKeyring(field) },
                { tag: "export", ask: field => Vault.exportAllCredentials(field, null) },
                { tag: "the file's password", ask: field => Vault.exportAllCredentials(null, field) },
                { tag: "import", ask: field => Vault.readExport(field) },
            ]
        }

        function test_aSecretLeavesItsField(data) {
            for (const letter of "madeup")
                keyClick(letter)
            compare(field.length, 6)
            const before = TestVault.leftBehind()
            data.ask(field)
            compare(field.length, 0)
            compare(TestVault.leftBehind(), before)
        }

        function test_theListsAreEmpty() {
            compare(Credentials.rowCount(), 0)
            compare(ImportItems.rowCount(), 0)
            compare(ImportItems.answer(0, "replace", ""), false)
            compare(Vault.olderPaths.length, 0)
            compare(Vault.importIsRead, false)
            // Without a vault there is nothing to forget either.
            Vault.closeEditor()
            Vault.forgetRemoved()
            Vault.forgetReplaced()
            Vault.forgetExport()
            Vault.forgetImport()
        }

        function test_noFieldIsNoHarm() {
            Vault.openWithPassword(null)
            compare(Vault.busy, false)
        }
    }
}
