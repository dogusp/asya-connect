import QtQuick
import QtTest
import AsyaConnect

// The controls of the dialogs and the settings, alone: keyboard, focus, names, roles and states.
Item {
    id: root
    width: 700
    height: 500

    Component { id: buttonComponent; Button { text: "Save"; key: "Enter"; kind: "accent" } }
    Component { id: switchComponent; Switch { text: "With the screen"; hint: "Said under it" } }
    Component { id: checkComponent; CheckBox { text: "Unlock by itself"; hint: "Said under it"; width: 300 } }
    Component { id: segmentsComponent; Segmented { name: "Kind"; texts: ["One", "Two", "Three"]; current: 1 } }
    Component { id: choiceComponent; Choice { name: "Lock"; texts: ["One", "Two", "Three"]; current: 1 } }
    Component { id: secretComponent; SecretField { name: "Vault password" } }
    Component { id: areaComponent; Column { property alias area: area; TextArea { id: area; name: "Notes" } TextField { id: after; objectName: "after"; name: "After" } } }
    Component {
        id: formComponent
        FormField {
            id: form
            width: 300
            label: "Name"
            hint: "A hint"
            TextField { objectName: "inner"; width: parent.width; name: "Name"; about: form.about; invalid: form.error !== "" }
        }
    }
    Component {
        id: dialogComponent
        Dialog {
            id: dialog
            parent: root
            title: "A question"
            text: "<b>Plain</b>"
            first: field
            TextField { id: field; objectName: "field"; name: "Field" }
            buttons: Button { objectName: "other"; text: "Other" }
        }
    }
    Component { id: lineComponent; StateLine { width: 300 } }
    Component { id: barComponent; StrengthBar { width: 300 } }

    SignalSpy { id: spy }

    TestCase {
        name: "FormControls"
        when: windowShown

        function listen(target, name) {
            spy.target = target
            spy.signalName = name
            spy.clear()
        }

        function test_aButtonIsPressedByEveryKeyAndNotWhileItWaits() {
            const button = createTemporaryObject(buttonComponent, root)
            compare(button.Accessible.role, Accessible.Button)
            compare(button.Accessible.name, "Save")
            listen(button, "clicked")
            button.forceActiveFocus(Qt.TabFocusReason)
            verify(findChild(button, "focusRing").visible)
            keyClick(Qt.Key_Space)
            keyClick(Qt.Key_Return)
            keyClick(Qt.Key_Enter)
            mouseClick(button)
            compare(spy.count, 4)
            button.waiting = true
            keyClick(Qt.Key_Return)
            mouseClick(button)
            compare(spy.count, 4)
            verify(button.activeFocus, "it keeps the focus while it waits")
        }

        function test_aSwitchOnlyAsks_data() {
            return [{ tag: "switch", component: switchComponent }, { tag: "check box", component: checkComponent }]
        }
        function test_aSwitchOnlyAsks(data) {
            const control = createTemporaryObject(data.component, root)
            compare(control.Accessible.role, Accessible.CheckBox)
            compare(control.Accessible.description, "Said under it")
            verify(control.Accessible.checkable)
            listen(control, "clicked")
            control.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Space)
            mouseClick(control)
            compare(spy.count, 2)
            verify(!control.Accessible.checked, "its owner says what it is")
            control.checked = true
            verify(control.Accessible.checked)
            control.enabled = false
            mouseClick(control)
            compare(spy.count, 2)
        }

        function test_segmentsAreChosenWithTheArrows() {
            const control = createTemporaryObject(segmentsComponent, root)
            listen(control, "chosen")
            control.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Right)
            keyClick(Qt.Key_Left)
            keyClick(Qt.Key_Home)
            keyClick(Qt.Key_End)
            compare(spy.signalArguments.map((one) => one[0]), [2, 0, 0, 2])
            compare(control.current, 1)
            control.current = 0
            keyClick(Qt.Key_Left)
            compare(spy.count, 4)
        }

        function test_aChoiceOpensAndChooses() {
            const control = createTemporaryObject(choiceComponent, root)
            compare(control.Accessible.role, Accessible.ComboBox)
            compare(control.Accessible.name, "Lock: Two")
            listen(control, "chosen")
            control.forceActiveFocus(Qt.TabFocusReason)
            keyClick(Qt.Key_Down)
            const list = findChild(control, "list")
            tryCompare(list, "opened", true)
            compare(list.count, 3)
            verify(list.itemAt(1).ticked)
            compare(list.currentIndex, 1)
            keyClick(Qt.Key_Down)
            keyClick(Qt.Key_Return)
            compare(spy.count, 1)
            compare(spy.signalArguments[0][0], 2)
            tryCompare(list, "visible", false)
            verify(control.activeFocus)
            // Escape changes nothing, and so does the one that holds.
            keyClick(Qt.Key_Space)
            tryCompare(list, "opened", true)
            keyClick(Qt.Key_Escape)
            tryCompare(list, "visible", false)
            compare(spy.count, 1)
        }

        function test_aSecretIsHiddenUntilTheEyeIsPressed() {
            const field = createTemporaryObject(secretComponent, root)
            verify(field.Accessible.passwordEdit)
            compare(field.echoMode, TextInput.Password)
            const eye = findChild(field, "eye")
            verify(!eye.enabled, "there is nothing to show")
            field.forceActiveFocus(Qt.TabFocusReason)
            keyClick("a")
            keyClick("b")
            verify(eye.enabled)
            keyClick(Qt.Key_Tab)
            verify(eye.activeFocus)
            keyClick(Qt.Key_Space)
            compare(field.echoMode, TextInput.Normal)
            verify(eye.Accessible.checked)
            verify(field.Accessible.passwordEdit, "a screen reader never reads it aloud")
            Security.wipe(field)
            compare(field.length, 0)
            compare(field.echoMode, TextInput.Password, "the next one is hidden again")
        }

        function test_notesTakeEnterAndGiveTabAway() {
            const column = createTemporaryObject(areaComponent, root)
            column.area.forceActiveFocus(Qt.TabFocusReason)
            keyClick("a")
            keyClick(Qt.Key_Return)
            keyClick("b")
            compare(column.area.text, "a\nb")
            keyClick(Qt.Key_Tab)
            compare(column.area.text, "a\nb")
            verify(findChild(column, "after").activeFocus)
            keyClick(Qt.Key_Backtab)
            verify(column.area.activeFocus)
        }

        function test_aFormSaysWhatIsWrongInPlaceOfTheHint() {
            const form = createTemporaryObject(formComponent, root)
            const inner = findChild(form, "inner")
            compare(inner.Accessible.description, "A hint")
            verify(findChild(form, "hint").visible)
            verify(!findChild(form, "error").visible)
            form.error = "It is taken."
            compare(inner.Accessible.description, "It is taken.")
            verify(!findChild(form, "hint").visible)
            verify(findChild(form, "error").visible)
            compare(findChild(form, "error").Accessible.role, Accessible.AlertMessage)
        }

        function test_aDialogHearsEnterAndEscape() {
            const dialog = createTemporaryObject(dialogComponent, root)
            compare(dialog.Accessible.role, Accessible.Dialog)
            compare(dialog.Accessible.name, "A question")
            compare(findChild(dialog, "dialogText").text, "<b>Plain</b>")
            findChild(dialog, "field").forceActiveFocus(Qt.TabFocusReason)
            listen(dialog, "accepted")
            keyClick(Qt.Key_Return)
            compare(spy.count, 1)
            listen(dialog, "rejected")
            keyClick(Qt.Key_Escape)
            compare(spy.count, 1)
            // Enter on another button presses that one alone.
            const other = findChild(dialog, "other")
            other.forceActiveFocus(Qt.TabFocusReason)
            listen(dialog, "accepted")
            keyClick(Qt.Key_Return)
            compare(spy.count, 0)
        }

        function test_aDialogFitsASmallWindowAndShowsTheFocus() {
            const dialog = createTemporaryObject(dialogComponent, root)
            dialog.room = 200
            verify(dialog.height <= 200)
            const other = findChild(dialog, "other")
            other.forceActiveFocus(Qt.TabFocusReason)
            const at = other.mapToItem(dialog, 0, 0).y
            verify(at >= 0 && at + other.height <= dialog.height, "the button with the focus is in view")
        }

        function test_aStateHasASignOfItsOwn() {
            const line = createTemporaryObject(lineComponent, root, { text: "Said" })
            const paths = []
            for (const kind of ["yes", "perhaps", "no"]) {
                line.kind = kind
                const sign = Array.from(line.children).find((child) => child.path !== undefined)
                verify(!paths.includes(sign.path), kind)
                paths.push(sign.path)
            }
        }

        function test_theStrengthIsSaidInWords() {
            const bar = createTemporaryObject(barComponent, root)
            verify(!bar.visible)
            bar.parts = 3
            bar.word = "Strong"
            verify(bar.visible)
            compare(bar.Accessible.name, "Password strength: Strong")
        }
    }
}
