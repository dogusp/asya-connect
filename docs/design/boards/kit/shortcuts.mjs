// The shortcuts of shortcuts.png (Linux and Windows) and their Mac keys (board G4).
import { key } from "./kit.mjs";

export const shortcuts = {
  "Sessions": [["Quick connect or search", "Ctrl Shift K", "⌘K"], ["Open a connection in a new tab", "Ctrl Shift T", "⌘T"], ["Close the tab", "Ctrl Shift W", "⌘W"], ["Next tab", "Ctrl Page Down", "⇧⌘]"], ["Previous tab", "Ctrl Page Up", "⇧⌘["], ["Split beside", "Ctrl Shift D", "⇧⌘D"], ["Find in the output", "Ctrl Shift F", "⌘F"], ["Copy", "Ctrl Shift C", "⌘C"], ["Paste", "Ctrl Shift V", "⌘V"], ["Reconnect", "Ctrl Shift R", "⌘R"]],
  "Remote screens (RDP, VNC)": [["Full screen", "F11", "⌃⌘F"], ["Leave full screen", "Ctrl Alt Enter", "⌃⌘F"], ["Send Ctrl+Alt+Del", "Ctrl Alt End", "⌃⌥⌘⌫"], ["Let go of the keyboard", "Right Ctrl", "Right ⌘"], ["Fit to the window", "Ctrl Shift 0", "⌘0"]],
  "Connection list": [["Open", "Enter", "⏎"], ["Edit", "Alt Enter", "⌥⏎"], ["New connection", "Ctrl N", "⌘N"], ["Duplicate", "Ctrl D", "⌘D"], ["Rename", "F2", "F2"], ["Delete, with undo", "Delete", "⌘⌫"], ["Undo", "Ctrl Z", "⌘Z"], ["Filter", "Ctrl F", "⌘F"], ["Lock the vault", "Ctrl Shift L", "⌘L"], ["Settings", "Ctrl ,", "⌘,"], ["This list", "Ctrl Shift ?", "⌘/"]],
};
export const list = (name, mac) => `<div class="small-strong m" style="margin-bottom:6px">${name}</div>${shortcuts[name].map(([t, pc, m]) => `<div class="row" style="height:32px;border-bottom:1px solid var(--border)"><span class="ui t grow">${t}</span>${key(mac ? m : pc)}</div>`).join("")}`;
