import QtQuick
import AsyaConnect

// A field of a form with its name over it, and under it a hint or what is wrong with it. The field inside
// gets both as its accessible description through `about`.
Column {
    id: form

    property string label
    property string hint
    property string error
    default property alias content: slot.data
    readonly property string about: error !== "" ? error : hint

    spacing: Theme.space6

    Label {
        // The field's own name says it.
        Accessible.ignored: true
        width: parent.width
        visible: text !== ""
        text: form.label
        style: Theme.smallStrong
        color: Theme.soft
    }
    Item {
        id: slot
        width: parent.width
        height: childrenRect.height
    }
    Label {
        objectName: "hint"
        Accessible.ignored: true
        width: parent.width
        visible: form.error === "" && form.hint !== ""
        text: form.hint
        wrapMode: Text.Wrap
        style: Theme.small
        prose: true
        color: Theme.muted
    }
    StateLine {
        objectName: "error"
        width: parent.width
        visible: form.error !== ""
        kind: "error"
        text: form.error
    }
}
