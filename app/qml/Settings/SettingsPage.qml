import QtQuick
import QtQuick.Templates as T
import AsyaConnect

// A page of the settings that scrolls, with what has the focus in view.
Flickable {
    id: page

    property string title
    default property alias content: column.data

    contentHeight: column.height + 2 * Theme.space24
    contentWidth: width
    boundsBehavior: Flickable.StopAtBounds
    interactive: contentHeight > height
    clip: true
    T.ScrollBar.vertical: ScrollBar { Accessible.name: page.title }

    Accessible.role: Accessible.Pane
    Accessible.name: title

    Connections {
        target: page.Window.window
        function onActiveFocusItemChanged() {
            const item = page.Window.window ? page.Window.window.activeFocusItem : null
            let at = item
            while (at && at !== column)
                at = at.parent
            if (!at || !page.interactive)
                return
            const top = item.mapToItem(page.contentItem, 0, 0).y
            if (top - Theme.space24 < page.contentY)
                page.contentY = Math.max(0, top - Theme.space24)
            else if (top + item.height + Theme.space24 > page.contentY + page.height)
                page.contentY = Math.min(page.contentHeight - page.height, top + item.height + Theme.space24 - page.height)
        }
    }

    Column {
        id: column
        x: Theme.dialogPaddingVertical
        y: Theme.space24
        width: page.width - 2 * Theme.dialogPaddingVertical
        spacing: Theme.space16

        Label {
            width: parent.width
            text: page.title
            style: Theme.titleL
            Accessible.role: Accessible.Heading
        }
    }
}
