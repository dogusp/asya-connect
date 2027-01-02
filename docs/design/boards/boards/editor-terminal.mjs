// editor-terminal.png with the names of our own colours and of the product.
import { cb, editor, field, group, head, hint, row, seg, sep, toggle, two, window } from "../kit/kit.mjs";

const asIn = (v) => `${v} <span class="m">· as in Settings</span>`;
export default window({ over: editor({ proto: "ssh", page: "Terminal", crumb: "Team › Production › Web", saved: "Saved as web-01.toml in the Team share.", head: head("Terminal", "Yours alone: kept on this computer, not in the Team share. “As in Settings” follows Settings › Terminal.") }, [
  group("Font size", field({ v: asIn("13 px"), list: true })),
  group("Colours", field({ v: asIn("Graphite"), list: true }), "Follows light and dark. Its own scheme tells a server apart."),
  group("Cursor", row([seg(["Block", "Bar", "Underline"], 0, { w: 236 }), row([cb(false), '<span class="ui t">Blink</span>'])], { gap: 16 })),
  group("Scrollback", field({ v: "10,000", suf: "lines" }), "At most 100,000; kept in memory, never on disk."),
  sep(0),
  group("Terminal type", field({ v: "xterm-256color", mono: true }), "Sent to web-01 as TERM. Saved in the connection."),
], [
  group("Bell", seg(["Off", "Mark the tab", "Sound"], 1), "The screen never flashes. At most one bell a second."),
  `<div><div class="lab" style="margin-bottom:11px">Selection and paste</div>${toggle(false, "Copy text when I select it", "Off: Ctrl+Shift+C copies. Middle-click pastes the selection either way.")}${toggle(true, "Ask before pasting more than one line", "Pastes over 5 KiB, or with hidden or direction characters, are always shown first.", { style: "margin-top:14px" })}</div>`,
  `<div style="height:58px"></div>`, sep(0),
  `<div><div class="lab">Encoding</div><div class="ui t" style="padding:7px 0">UTF-8</div>${hint("The only encoding Asya Connect speaks, as most terminals today.")}</div>`,
]) });
