// S9: says what a file manager hands over when files are dropped on a window of ours. It reads each of
// them to see whether it may, and says only how that went.
import QtQuick

Window {
    id: window

    width: 640
    height: 320
    visible: true
    title: "Drop"
    color: "#202124"

    property string said: "Drop two files and a folder here"

    function say(text) {
        console.log(text);
        said += "\n" + text;
    }

    // The name only: where somebody's files are is not written down.
    function place(url) {
        const path = decodeURIComponent(url.toString());
        const inDocuments = /\/run\/(user\/\d+|flatpak)\/doc\//.test(path);
        return path.replace(/\/.*\//, inDocuments ? "/…document portal…/" : "/…/");
    }

    // Needs QML_XHR_ALLOW_FILE_READ=1, which run.sh sets.
    function tryToRead(url) {
        const request = new XMLHttpRequest();
        request.onreadystatechange = () => {
            if (request.readyState === XMLHttpRequest.DONE) {
                const length = request.response ? request.response.byteLength : 0;
                const how = length > 0 ? "can be read" : "can't be read, or is a folder or empty";
                window.say("  " + place(url) + ": " + how);
            }
        };
        request.responseType = "arraybuffer";
        request.open("GET", url);
        request.send();
    }

    Text {
        anchors.fill: parent
        anchors.margins: 16
        color: "#e8eaed"
        font.pixelSize: 13
        text: window.said
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
    }

    DropArea {
        anchors.fill: parent

        onDropped: drop => {
            window.said = "";
            window.say("formats: " + drop.formats.join(", "));
            window.say("actions: " + drop.supportedActions + ", proposed " + drop.proposedAction);
            window.say("addresses: " + drop.urls.length);
            for (const url of drop.urls)
                window.tryToRead(url);
            for (const format of ["application/vnd.portal.filetransfer", "application/vnd.portal.files"]) {
                if (drop.formats.includes(format)) {
                    // run.sh gives it to the portal. It is good for one use.
                    const key = drop.getDataAsString(format).replace(/\0/g, "").trim();
                    console.log("KEY " + key);
                }
            }
            // The files stay where they are, whatever was proposed.
            drop.accept(Qt.CopyAction);
        }
    }
}
