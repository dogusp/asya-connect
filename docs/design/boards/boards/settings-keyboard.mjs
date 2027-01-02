// D5: the key that gives the keyboard back, and the shortcuts.
import { card, field, gap, group, icon, key, row, scrollbar, settings, toggle, window } from "../kit/kit.mjs";
import { section } from "../kit/settings.mjs";
import { list } from "../kit/shortcuts.mjs";

export default window({ over: settings("Keyboard", [
  `<div class="title-l">Keyboard</div><div class="body s" style="margin:4px 0 16px">While a session has the focus, every key goes to it, except the ones below.</div>`,
  card([
    section("Remote screens"),
    `<div class="row" style="gap:24px;align-items:flex-start"><div style="width:363px">${group("Let go of the keyboard with", field({ v: "Right Ctrl", list: true }), "Press and release it alone. Together with another key it goes to the remote side.")}</div><div style="width:363px">${group("Try it", row([field({ v: key("Right Ctrl"), w: 240 }), `<span class="pos">${icon("check")}</span><span class="ui s">That works</span>`], { gap: 8 }), "Click the field, then press the key.")}</div></div>`,
  ], { style: "margin-bottom:18px" }),
  `<div class="row" style="margin-bottom:12px"><span class="body-strong grow">Shortcuts</span>${field({ ph: "Find a shortcut", icon: "search", w: 240 })}</div>`,
  `<div data-scroll style="position:relative;height:302px;overflow:hidden;margin:0 -12px;padding:0 12px"><div class="row" style="gap:32px;align-items:flex-start"><div style="width:375px">${list("Sessions")}</div><div style="width:375px">${list("Remote screens (RDP, VNC)")}${gap(16)}${list("Connection list")}</div></div>${scrollbar(0, 178, 0)}</div>`,
]) });
