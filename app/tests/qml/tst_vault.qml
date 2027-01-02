import QtQuick
import QtTest
import AsyaConnect

// What is typed into a field for the vault leaves the field, whatever becomes of it. There is no vault
// behind `Vault` here (tests/vault.rs has one): nothing is opened, and no password is real.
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

        function init() {
            field = createTemporaryObject(fieldComponent, root)
            field.forceActiveFocus()
            tryCompare(field, "activeFocus", true)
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

        function test_noFieldIsNoHarm() {
            Vault.openWithPassword(null)
            compare(Vault.busy, false)
        }
    }
}
