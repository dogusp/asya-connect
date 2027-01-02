// D3: the terminal's defaults, with a preview that follows them.
import { btn, cb, col, field, gap, group, prompt, row, seg, settings, terminal, toggle, two, window } from "../kit/kit.mjs";

const lines = [
  prompt + "systemctl status nginx --no-pager",
  '<span class="g">●</span> nginx.service - A high performance web server and a reverse proxy server',
  '     Active: <span class="g">active (running)</span> since Tue 2026-12-15 22:04:11 UTC; 11h ago',
  '<span class="y">2026/12/16 09:10:02 [warn] 1185#1185: *8812 an upstream response is <span style="background:var(--sel);color:var(--text)">buffered to a temporary file</span></span>',
  prompt + '<span class="cur"></span>',
];

export default window({ over: settings("Terminal", [
  `<div class="title-l">Terminal</div><div class="body s" style="margin:4px 0 14px">For every SSH connection that has no choice of its own.</div>`,
  `<div style="height:132px;border:1px solid var(--border);border-radius:8px;background:var(--term);overflow:hidden;margin-bottom:16px">${terminal({ lines, style: "padding:20px 16px" })}</div>`,
  `<div class="row" style="gap:24px;align-items:flex-start">`,
  col([
    group("Font size", field({ v: "13 px", list: true })),
    two(group("Colours in light", field({ v: "Graphite light", list: true })), group("Colours in dark", field({ v: "Graphite dark", list: true }))),
    group("Cursor", row([seg(["Block", "Bar", "Underline"], 0, { w: 256 }), row([cb(false), '<span class="ui t">Blink</span>'])], { gap: 16 })),
    group("Scrollback", field({ v: "10,000", suf: "lines" }), "At most 100,000; kept in memory, never on disk."),
  ], { style: "width:379px" }),
  col([
    group("Bell", seg(["Off", "Mark the tab", "Sound"], 1), "The screen never flashes. At most one bell a second."),
    col([
      toggle(false, "Copy text when I select it", "Off: Ctrl+Shift+C copies. Middle-click pastes the selection either way."),
      toggle(true, "Ask before pasting more than one line", "Pastes over 5 KiB, or with hidden or direction characters, are always shown first."),
    ], { gap: 12 }),
    `<div class="card" style="padding:7px 8px 7px 15px"><div class="row" style="gap:8px"><span class="ui t grow">Connections with their own choice: 3</span>${btn("Show", { size: "md" })}</div></div>`,
  ], { style: "width:379px" }),
  `</div>`,
  gap(10), btn("Back to the defaults", { kind: "plain flush" }),
]) });
