// F1: the menus of a remote screen's header, choosing monitors, and the status bar.
import { btn, btns, cols, icon, item, menu, question, sessionHead, sheet, small, sp, statusBar } from "../kit/kit.mjs";
import { bar, where } from "../kit/remote.mjs";

const more = [{ t: "Reconnect", k: "Ctrl Shift R" }, { t: "Show log" }, { t: "Edit connection…", k: "Alt Enter" }, { t: "Disconnect" }];
const monitor = (n, x, y, w, h, size, on, main) => `<div style="position:absolute;left:${x}px;top:${y}px;width:${w}px;height:${h}px;border:1px solid var(--${on ? "accent" : "faint"});border-radius:6px;background:var(--${on ? "sel" : "pane"});padding:10px 12px"><div class="row"><span class="title-m grow">${n}</span>${on ? `<span class="acc">${icon("check")}</span>` : ""}</div><div class="small ${on ? "s" : "m"}" style="margin-top:4px">${size}${main ? "<br>Main" : ""}</div></div>`;
const choose = (on, say, button, off) => question({ shadow: false, w: 560, title: "Which monitors does win-jump use?" },
  `<div style="position:relative;height:200px;background:var(--win);border:1px solid var(--border);border-radius:8px">${monitor(1, 26, 75, 133, 75, "1920×1080", on[0])}${monitor(2, 161, 50, 178, 100, "2560×1440", on[1], true)}${monitor(3, 341, 75, 133, 75, "1920×1080", on[2])}</div>`,
  `<div style="margin-top:10px">${say}</div>`, btns([btn("All"), sp, btn("Cancel"), btn(button, { kind: "accent", off })], { style: "margin-top:20px" }));
const head = (o) => `<div style="border:1px solid var(--border);border-bottom:0;width:1206px">${sessionHead(o)}</div>`;
const status = (words, size) => `<div style="border:1px solid var(--border);border-top:0;width:1206px">${statusBar(`<span class="row" style="gap:5px">${words}</span><span class="m12" style="margin-left:16px">${size}</span>`)}</div>`;

export default sheet("The menus of a remote screen", "Under the buttons of the header. What is rare is in “…”.", cols([
  item("The header of RDP and of VNC: the first button opens a menu and shows the choice", head({ who: "operator@win-jump", about: "win-jump.example.internal:3389 · TLS with NLA · certificate pinned", buttons: [{ t: "Fit to window", menu: true }, "Send keys", "Clipboard: on", "Full screen"] }) + `<div style="height:8px"></div>` + head({ who: "kiosk-lobby", about: "kiosk-lobby.example.internal:5901 · VNC inside an SSH tunnel through bastion-01", buttons: [{ t: "Scaled 75 %", menu: true }, "View only: off", "Send keys", "Clipboard: off"] })),
]), cols([
  item("Screen (RDP)", menu([{ t: "Fit to window", on: true, h: "The remote desktop changes its size" }, { t: "Scale to window" }, { t: "Actual size" }, { t: "Fixed size…" }, "-", { t: "One monitor, this one", on: true }, { t: "All monitors (3)" }, { t: "Choose monitors…" }, "-", { t: "Full screen", k: "F11" }], { w: 282 })),
  item("Screen (VNC)", menu([{ t: "Scale to window", on: true }, { t: "Actual size" }, { t: "50 %" }, { t: "200 %" }, "-", { t: "Full screen", k: "F11" }], { w: 282 })),
], [
  item("Send keys", menu([{ t: "Ctrl+Alt+Del", k: "Ctrl Alt End" }, { t: "Windows key" }, { t: "Windows+L (locks it)" }, { t: "Alt+Tab" }, { t: "Ctrl+Esc" }, { t: "Print Screen" }, { t: "Alt+F4" }, "-", { t: "Type the clipboard…" }], { w: 282 })),
  item("More (VNC)", menu([{ t: "View only" }, { t: "Picture", sub: true }, { t: "Refresh the screen" }, "-", ...more], { w: 282 })),
], [
  item("More (RDP)", menu([{ t: "Sound: here", on: true }, { t: "Microphone: off", h: "After reconnecting" }, { t: "Shared folder: win-jump…" }, { t: "Printers: off", h: "After reconnecting" }, { t: "Smart cards: off", h: "After reconnecting" }, "-", { t: "Picture", sub: true, sel: true }, "-", ...more], { w: 282 })),
  item("Picture", menu([{ t: "Automatic", on: true }, { t: "Best" }, { t: "Least data" }], { w: 282 })),
]), cols([
  item("Choose monitors", choose([false, true, true], small("Kept on this computer."), "Use 2 monitors")),
], [
  item("They must touch", choose([true, false, true], `<div class="small neg row" style="gap:6px">${icon("tri", { size: 13 })}Monitors 1 and 3 don't touch. Add 2.</div>`, "Use 2 monitors", true)),
]), cols([
  item("Type the clipboard, when it is long", question({ shadow: false, w: 560, title: "Type 2,140 characters into win-jump?" }, '<div class="body s">They are typed key by key, for fields that can\'t be pasted into.</div>', btns([sp, btn("Cancel", { focus: true }), btn("Type them")]))),
], [
  item("The bar on a screen under 900 wide: the rest is in More", bar({ b: "RDP", name: "win-jump", parts: ["Send keys", "More"], minimise: false })),
]), cols([
  item("The bar in full screen, for VNC", bar({ b: "VNC", name: "kiosk-lobby", parts: ["View only: off", "Send keys", "Clipboard: off", "More"] })),
  item("Where the keyboard is: at the right of the status bar, before the size", [status(where.there, "1920×1080 · 30 fps"), status(where.here, "1920×1080 · 30 fps"), status(where.partly, "1920×1080 · 30 fps"), status(where.view, "1280×720 · 15 fps")].join('<div style="height:8px"></div>')),
]));
