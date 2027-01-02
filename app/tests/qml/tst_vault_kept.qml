import QtQuick
import QtTest
import AsyaConnect

// `Vault` with a keeper behind it, on a computer that has no place for a vault. The keeper stays until the
// process ends, so this file comes after tst_vault.qml, by its name.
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
        name: "VaultKept"
        when: windowShown

        SignalSpy {
            id: finished
            target: Vault
            signalName: "finished"
        }

        function initTestCase() {
            verify(TestVault.keep())
            tryCompare(Vault, "state", "unavailable")
            verify(Vault.troubleText !== "")
        }

        function init() {
            finished.clear()
        }

        function endsWith(number, action, kind) {
            verify(number > 0)
            compare(finished.count, 0)
            tryCompare(finished, "count", 1)
            compare(finished.signalArguments[0][0], number)
            compare(finished.signalArguments[0][1], action)
            compare(finished.signalArguments[0][2], kind)
            verify(finished.signalArguments[0][3] !== "")
            finished.clear()
        }

        function test_noFieldIsNoHarm() {
            endsWith(Vault.openWithPassword(null), "open", "notText")
            endsWith(Vault.answerPin(null), "answerPin", "notText")
            compare(Vault.busy, false)
        }

        // Half of a letter that needs two units.
        function test_halfACharacterIsToldAlsoForAPin() {
            const field = createTemporaryObject(fieldComponent, root)
            field.text = "12" + String.fromCharCode(0xd83d)
            endsWith(Vault.answerPin(field), "answerPin", "notText")
            compare(field.length, 0)
        }

        function test_aPinThatNobodyAskedFor() {
            const field = createTemporaryObject(fieldComponent, root)
            field.text = "1234"
            endsWith(Vault.answerPin(field), "answerPin", "notAsked")
        }

        // There is no vault to do it with, which is said before any dialog opens.
        function test_noDialogOpensWithoutAVault() {
            endsWith(Vault.chooseExportFile(), "chooseExport", "unavailable")
            endsWith(Vault.chooseImportFile(), "chooseImport", "unavailable")
            endsWith(Vault.chooseKeyFile(), "takeKey", "unavailable")
            endsWith(Vault.exportCredentials(null, null, ["id"]), "export", "notText")
            compare(Vault.exportFile, "")
        }

        function test_eachRequestHasANumberOfItsOwn() {
            const one = Vault.openWithKeyring()
            const other = Vault.openWithKeyring()
            verify(one !== other)
            tryCompare(finished, "count", 2)
            compare(finished.signalArguments[0][0], one)
            compare(finished.signalArguments[1][0], other)
            compare(finished.signalArguments[1][2], "unavailable")
        }
    }
}
