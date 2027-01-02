pragma ComponentBehavior: Bound
import QtQuick
import AsyaConnect

// The settings, over the window (`settings-security.png`, `credentials.png`): the pages on the left, the
// one that is chosen on the right. Each change holds at once; there is nothing to save. Only the pages that
// are there are listed.
FocusScope {
    id: settings

    required property var host
    property string page: "security"
    readonly property Item first: pageList
    readonly property var pages: [
        { word: "credentials", name: "Credentials", view: credentialsPage },
        { word: "security", name: "Security", view: securityPage }
    ]
    readonly property int current: pages.findIndex((one) => one.word === page)

    width: Math.min(Theme.settingsWidth, parent.width - 2 * Theme.dialogMargin)
    height: Math.min(Theme.settingsHeight, parent.height - 2 * Theme.dialogMargin)

    Accessible.role: Accessible.Dialog
    Accessible.name: "Settings"

    Keys.onEscapePressed: host.closeSettings()

    Rectangle {
        anchors.fill: parent
        radius: Theme.dialogRadius
        color: Theme.pane
        border.width: Theme.windowBorder
        border.color: Theme.bstrong
    }
    Label {
        anchors { left: parent.left; leftMargin: Theme.space16; verticalCenter: closeButton.verticalCenter }
        text: "Settings"
        style: Theme.titleM
        Accessible.role: Accessible.Heading
    }
    IconButton {
        id: closeButton
        objectName: "closeSettings"
        anchors { right: parent.right; rightMargin: Theme.space12; top: parent.top; topMargin: (Theme.settingsHeader - height) / 2 }
        iconPath: Icons.close
        text: "Close the settings"
        onClicked: settings.host.closeSettings()
    }
    Separator {
        id: under
        anchors { left: parent.left; right: parent.right; top: parent.top; topMargin: Theme.settingsHeader }
    }
    Rectangle {
        id: side
        anchors { left: parent.left; leftMargin: Theme.windowBorder; top: under.bottom; bottom: parent.bottom; bottomMargin: Theme.windowBorder }
        width: Math.min(Theme.settingsList, settings.width / 4)
        bottomLeftRadius: Theme.dialogRadius - Theme.windowBorder
        color: Theme.win
    }
    Rectangle {
        anchors { left: side.right; top: under.bottom; bottom: side.bottom }
        width: Theme.outline
        color: Theme.border
    }

    ListView {
        id: pageList
        objectName: "pageList"
        anchors { fill: side; margins: Theme.space8 }
        model: settings.pages
        activeFocusOnTab: true
        keyNavigationEnabled: false
        currentIndex: settings.current
        highlightFollowsCurrentItem: false
        boundsBehavior: Flickable.StopAtBounds
        Accessible.role: Accessible.PageTabList
        Accessible.name: "Pages of the settings"
        // The ring shows when the keyboard brought the focus.
        property bool keyboardFocus: activeFocus

        function go(to) {
            if (to >= 0 && to < settings.pages.length)
                settings.page = settings.pages[to].word
        }
        Keys.onPressed: (event) => {
            if (event.modifiers !== Qt.NoModifier && event.modifiers !== Qt.KeypadModifier)
                return
            if (event.key === Qt.Key_Down)
                go(settings.current + 1)
            else if (event.key === Qt.Key_Up)
                go(settings.current - 1)
            else if (event.key === Qt.Key_Home)
                go(0)
            else if (event.key === Qt.Key_End)
                go(settings.pages.length - 1)
            else
                return
            event.accepted = true
        }

        delegate: Item {
            id: row
            required property int index
            required property var modelData
            readonly property bool on: index === settings.current

            width: pageList.width
            height: Theme.menuItemHeight

            Accessible.role: Accessible.PageTab
            Accessible.name: modelData.name
            Accessible.selectable: true
            Accessible.selected: on
            Accessible.focused: on && pageList.activeFocus
            Accessible.onPressAction: pageList.go(index)

            Rectangle {
                anchors.fill: parent
                radius: Theme.controlRadius
                color: row.on ? Theme.sel : hover.hovered ? Theme.seli : Theme.transparent
                border.width: Theme.more && row.on ? Theme.outline : 0
                border.color: Theme.accent
            }
            Rectangle {
                visible: row.on
                width: Theme.selectionBar
                height: parent.height
                radius: width / 2
                color: Theme.accent
            }
            Label {
                Accessible.ignored: true
                anchors { left: parent.left; leftMargin: Theme.space12; right: parent.right; rightMargin: Theme.space8; verticalCenter: parent.verticalCenter }
                text: row.modelData.name
                style: Theme.body
                color: row.on ? Theme.text : Theme.soft
            }
            FocusRing { visible: row.on && pageList.activeFocus }
            HoverHandler { id: hover }
            TapHandler {
                gesturePolicy: TapHandler.WithinBounds
                onTapped: pageList.go(row.index)
            }
        }
    }

    Loader {
        id: content
        objectName: "settingsPage"
        anchors { left: side.right; leftMargin: Theme.outline; right: parent.right; rightMargin: Theme.windowBorder; top: under.bottom; bottom: parent.bottom; bottomMargin: Theme.windowBorder }
        sourceComponent: settings.pages[settings.current]?.view ?? null
    }
    Component { id: credentialsPage; CredentialsPage { host: settings.host } }
    Component { id: securityPage; SecurityPage { host: settings.host } }
}
