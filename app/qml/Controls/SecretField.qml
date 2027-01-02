import QtQuick
import QtQuick.Templates as T
import AsyaConnect

// A field for a password, a PIN or a token. What is in it is never read here: the core takes it out of the
// field and wipes it (bridge/typed.rs), so nothing may bind to `text`. The eye shows it while the user
// wants to see it. Its dialog wipes it when it closes (`isSecret`).
TextField {
    id: field

    readonly property bool isSecret: true
    property bool eye: true
    property bool shown: false

    implicitHeight: Theme.fieldHeight
    rightPadding: eye ? Theme.iconButtonSize + Theme.space4 : Theme.controlPadding
    mono: shown
    echoMode: shown ? TextInput.Normal : TextInput.Password
    passwordCharacter: "•"
    passwordMaskDelay: 0
    inputMethodHints: Qt.ImhSensitiveData | Qt.ImhHiddenText | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
    Accessible.passwordEdit: true

    // Emptied by the core: the next thing that is typed is not shown.
    onLengthChanged: if (length === 0) shown = false

    IconButton {
        objectName: "eye"
        anchors { right: parent.right; rightMargin: (Theme.fieldHeight - height) / 2; verticalCenter: parent.verticalCenter }
        visible: field.eye
        enabled: field.enabled && field.length > 0
        iconPath: Icons.eye
        text: field.shown ? "Hide what is typed" : "Show what is typed"
        checkable: true
        checked: field.shown
        onClicked: field.shown = !field.shown
    }
}
