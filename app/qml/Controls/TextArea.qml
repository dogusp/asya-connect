import QtQuick
import QtQuick.Templates as T
import AsyaConnect

// A field for several lines of plain text (notes). Enter begins a line; Tab leaves the field, as in every
// other one.
T.TextArea {
    id: area

    property string name
    property string about
    property bool invalid: false

    implicitWidth: Theme.paneWidth
    implicitHeight: Math.max(Theme.fieldHeight, contentHeight + topPadding + bottomPadding)
    leftPadding: Theme.controlPadding
    rightPadding: Theme.controlPadding
    topPadding: (Theme.fieldHeight - Theme.ui.line) / 2
    bottomPadding: topPadding
    font.family: Theme.ui.family
    font.weight: Theme.ui.weight
    font.pixelSize: Theme.ui.size
    textFormat: TextEdit.PlainText
    wrapMode: TextEdit.Wrap
    color: enabled ? Theme.text : Theme.faint
    selectionColor: Theme.sel
    selectedTextColor: Theme.text
    selectByMouse: true

    Accessible.role: Accessible.EditableText
    Accessible.multiLine: true
    Accessible.name: name
    Accessible.description: about !== "" ? about : placeholderText

    Keys.onTabPressed: nextItemInFocusChain(true).forceActiveFocus(Qt.TabFocusReason)
    Keys.onBacktabPressed: nextItemInFocusChain(false).forceActiveFocus(Qt.BacktabFocusReason)

    background: Rectangle {
        radius: Theme.controlRadius
        color: Theme.pane
        border.width: area.activeFocus ? 0 : Theme.more ? Theme.inputEdgeMore : Theme.inputEdge
        border.color: area.invalid ? Theme.neg : area.enabled ? Theme.faint : Theme.border
    }
    Label {
        Accessible.ignored: true
        x: area.leftPadding
        y: area.topPadding
        visible: area.length === 0 && area.preeditText === ""
        text: area.placeholderText
        color: Theme.muted
    }
    FocusRing {
        objectName: "focusRing"
        visible: area.activeFocus
    }
}
