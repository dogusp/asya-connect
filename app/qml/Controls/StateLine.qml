import QtQuick
import AsyaConnect

// One sentence with the sign of what it is: "yes", "perhaps", "no" (a warning) or "error". The sign has
// another form for each, not only another colour. An error is told to screen readers when it comes.
Item {
    id: line

    property string kind
    property alias text: words.text
    property TypeStyle style: Theme.small

    implicitWidth: sign.width + Theme.space6 + words.implicitWidth
    implicitHeight: words.height

    Accessible.role: kind === "error" ? Accessible.AlertMessage : Accessible.StaticText
    Accessible.name: text
    Accessible.ignored: !visible || text === ""

    onTextChanged: if (kind === "error" && visible && text !== "") Accessible.announce(text, Accessible.Assertive)

    Icon {
        id: sign
        size: Theme.spinner
        y: (line.style.proseLine - height) / 2
        path: line.kind === "yes" ? Icons.check : line.kind === "perhaps" ? Icons.info : Icons.tri
        color: line.kind === "yes" ? Theme.pos : line.kind === "perhaps" ? Theme.muted : line.kind === "error" ? Theme.neg : Theme.warn
    }
    Label {
        id: words
        Accessible.ignored: true
        anchors { left: sign.right; leftMargin: Theme.space6; right: parent.right }
        wrapMode: Text.Wrap
        style: line.style
        prose: true
        color: line.kind === "error" ? Theme.neg : Theme.soft
    }
}
