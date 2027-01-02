// G2: the window on a Mac, the menu bar above it and the Session menu open over an RDP session.
import { at, remote, sessionHead, statusBar, window } from "../kit/kit.mjs";
import { macMenu, menuBar } from "../kit/mac.mjs";

const win = window({
  os: "mac", style: "height:772px;border-radius:10px",
  tabs: [{ b: "SSH", t: "web-01" }, { b: "SSH", t: "db-primary" }, { b: "RDP", t: "win-jump", on: true }], treeSel: "win-jump",
  head: sessionHead({ who: "operator@win-jump", about: "win-jump.example.internal:3389 · TLS with NLA · certificate pinned", buttons: [{ t: "Fit to window", menu: true }, "Send keys", "Clipboard: on", "Full screen"] }),
  session: `<div style="flex:1;display:flex;align-items:center;justify-content:center">${remote(976, 549)}</div>`,
  status: statusBar('3 sessions<span class="m12" style="margin-left:16px">1920×1080 · 30 fps</span>'),
});
export default `<div style="position:relative;width:1280px;height:800px;background:var(--seli)">${menuBar("Session")}${win}${at(264, 29, macMenu([
  { t: "Reconnect", k: "⌘R" }, { t: "Disconnect" }, "-", { t: "Send Ctrl+Alt+Del", k: "⌃⌥⌘⌫" }, { t: "Send keys", sub: true }, "-",
  { t: "Share the clipboard", on: true }, { t: "View only", off: true }, { t: "Sound", on: true }, { t: "Shared folder…" }, { t: "Monitors", sub: true }, "-", { t: "Show log" },
]))}</div>`;
