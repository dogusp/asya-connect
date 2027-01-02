pragma Singleton
import QtQuick

// Our icon set: SVG path data on a 16×16 grid, drawn as strokes of Theme.iconStroke by Icon
// and tinted from Theme (DESIGN.md, "Icon buttons: icons 16 px, stroke 1.8"). Paths, not image
// files, so they stay sharp at every scale and take their colour from the scheme in force.
QtObject {
    // Show or hide the connection pane: a window with a side bar.
    readonly property string pane: "M 3 2.5 H 13 A 1.5 1.5 0 0 1 14.5 4 V 12 A 1.5 1.5 0 0 1 13 13.5 H 3 A 1.5 1.5 0 0 1 1.5 12 V 4 A 1.5 1.5 0 0 1 3 2.5 Z M 6 2.5 V 13.5"
    readonly property string minimize: "M 4 8 H 12"
    readonly property string maximize: "M 4.5 3 H 11.5 A 1.5 1.5 0 0 1 13 4.5 V 11.5 A 1.5 1.5 0 0 1 11.5 13 H 4.5 A 1.5 1.5 0 0 1 3 11.5 V 4.5 A 1.5 1.5 0 0 1 4.5 3 Z"
    readonly property string restore: "M 3 6 H 10 V 13 H 3 Z M 6 6 V 3 H 13 V 10 H 10"
    readonly property string close: "M 4 4 L 12 12 M 12 4 L 4 12"
    // A folder's expander: pointing right when collapsed; turned a quarter when expanded.
    readonly property string chevron: "M 6 4 L 10 8 L 6 12"
    readonly property string folder: "M 2 4.5 A 1 1 0 0 1 3 3.5 H 6.2 L 7.7 5 H 13 A 1 1 0 0 1 14 6 V 12 A 1 1 0 0 1 13 13 H 3 A 1 1 0 0 1 2 12 Z"
    // The filter field: a funnel.
    readonly property string filter: "M 2.5 3.5 H 13.5 L 9.5 8.5 V 13 L 6.5 11.5 V 8.5 Z"
    // A source Asya Connect may not write.
    readonly property string lock: "M 4.5 7.5 H 11.5 A 1 1 0 0 1 12.5 8.5 V 12.5 A 1 1 0 0 1 11.5 13.5 H 4.5 A 1 1 0 0 1 3.5 12.5 V 8.5 A 1 1 0 0 1 4.5 7.5 Z M 5.5 7.5 V 5.5 A 2.5 2.5 0 0 1 10.5 5.5 V 7.5"
    // The empty session area: a shell prompt.
    readonly property string terminal: "M 3 4.5 L 7 8 L 3 11.5 M 8.5 12 H 13"
    // A search field: a magnifying glass.
    readonly property string search: "M 7 2.5 A 4.5 4.5 0 1 1 7 11.5 A 4.5 4.5 0 1 1 7 2.5 Z M 10.3 10.3 L 13.5 13.5"
    // Something new.
    readonly property string plus: "M 8 3 V 13 M 3 8 H 13"
    // The window's menu: the settings.
    readonly property string menu: "M 2.5 4.5 H 13.5 M 2.5 8 H 13.5 M 2.5 11.5 H 13.5"
    // What else can be done with a row: three dots.
    readonly property string more: "M 3.2 8 h .01 M 8 8 h .01 M 12.8 8 h .01"
    // It is so; the row that is chosen.
    readonly property string check: "M 3.5 8.5 L 6.5 11.5 L 12.5 5"
    // A list that opens.
    readonly property string down: "M 4 6 L 8 10 L 12 6"
    // Locked in.
    readonly property string shieldOk: "M 8 1.8 L 13.2 3.6 V 7.6 C 13.2 10.8 11 13.2 8 14.3 C 5 13.2 2.8 10.8 2.8 7.6 V 3.6 Z M 5.6 7.9 L 7.4 9.7 L 10.6 6.3"
    // Only partly locked in.
    readonly property string shieldOpen: "M 13.2 9 V 3.6 L 8 1.8 L 2.8 3.6 V 7.6 C 2.8 10.8 5 13.2 8 14.3 C 9.3 13.8 10.5 13.1 11.3 12.1 M 1.8 1.8 L 14.2 14.2"
    // The vault is open.
    readonly property string unlock: "M 4.5 7.5 H 11.5 A 1 1 0 0 1 12.5 8.5 V 12.5 A 1 1 0 0 1 11.5 13.5 H 4.5 A 1 1 0 0 1 3.5 12.5 V 8.5 A 1 1 0 0 1 4.5 7.5 Z M 5.5 7.5 V 4.8 A 2.5 2.5 0 0 1 10.4 4"
    // Something is wrong, or may go wrong.
    readonly property string tri: "M 8 2.2 L 14.5 13.6 H 1.5 Z M 8 6.6 V 9.6 M 8 11.6 h .01"
    // Something to know.
    readonly property string info: "M 8 1.8 A 6.2 6.2 0 1 1 8 14.2 A 6.2 6.2 0 1 1 8 1.8 Z M 8 7.6 V 11 M 8 5.2 h .01"
    // Show what is typed.
    readonly property string eye: "M 1.5 8 C 3 5 5.3 3.6 8 3.6 C 10.7 3.6 13 5 14.5 8 C 13 11 10.7 12.4 8 12.4 C 5.3 12.4 3 11 1.5 8 Z M 8 6.2 A 1.8 1.8 0 1 1 8 9.8 A 1.8 1.8 0 1 1 8 6.2 Z"
    // A security key.
    readonly property string usbkey: "M 5 5.5 H 11 A 1 1 0 0 1 12 6.5 V 13 A 1.5 1.5 0 0 1 10.5 14.5 H 5.5 A 1.5 1.5 0 0 1 4 13 V 6.5 A 1 1 0 0 1 5 5.5 Z M 5.7 5.5 V 1.8 H 10.3 V 5.5 M 8 8.6 A 1.5 1.5 0 1 1 8 11.6 A 1.5 1.5 0 1 1 8 8.6 Z"
    // A private key.
    readonly property string key: "M 5 8.2 A 2.9 2.9 0 1 1 5 14 A 2.9 2.9 0 1 1 5 8.2 Z M 7.1 9 L 14 2 M 11.3 4.7 L 13.6 7 M 9.2 6.8 L 10.9 8.5"
}
