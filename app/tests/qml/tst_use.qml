import QtQuick
import QtTest
import AsyaConnect

// What counts as use of the vault, which then stays open: what the user does in our windows, and nothing
// that happens by itself. The events go into the test's own window, as from the window system.
Item {
    id: root
    width: 400
    height: 200

    TextField {
        id: field
        name: "Anything"
    }

    TestCase {
        name: "Use"
        when: windowShown

        function init() {
            field.text = ""
            field.forceActiveFocus()
            tryCompare(field, "activeFocus", true)
        }

        function test_aKeyIsUseAndLettingGoOfItIsNot() {
            const before = TestVault.uses()
            keyPress(Qt.Key_A)
            const pressed = TestVault.uses()
            verify(pressed > before)
            keyRelease(Qt.Key_A)
            compare(TestVault.uses(), pressed)
        }

        // Also where nothing takes the key.
        function test_aKeyForNobodyIsUse() {
            const before = TestVault.uses()
            keyClick(Qt.Key_F9)
            verify(TestVault.uses() > before)
        }

        function test_aButtonIsUseAndMovingIsNot() {
            mouseMove(root, 300, 150)
            const before = TestVault.uses()
            mouseMove(root, 310, 160)
            mouseMove(root, 320, 170)
            compare(TestVault.uses(), before)
            mousePress(root, 320, 170)
            const pressed = TestVault.uses()
            // Once, and not for each item below it.
            compare(pressed, before + 1)
            mouseRelease(root, 320, 170)
            compare(TestVault.uses(), pressed)
        }

        function test_theWheelIsUse() {
            const before = TestVault.uses()
            mouseWheel(root, 300, 150, 0, 120)
            verify(TestVault.uses() > before)
        }

        function test_whatHappensByItselfIsNoUse() {
            const before = TestVault.uses()
            field.text = "set by the program"
            field.focus = false
            field.forceActiveFocus()
            root.width = 410
            wait(50)
            root.width = 400
            compare(TestVault.uses(), before)
        }
    }
}
