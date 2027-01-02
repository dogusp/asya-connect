// E4: VNC's encryption and picture.
import { btn, col, editor, field, group, head, hint, note, seg, toggle, window } from "../kit/kit.mjs";

const list = '<div class="ui" style="margin:4px 0 11px;padding-left:16px"><div style="display:list-item">Shares your clipboard, both ways <span class="m">(General)</span></div></div>';

export default window({ treeSel: "kiosk-lobby", over: editor({ proto: "vnc", page: "Advanced", crumb: "Team › Production", saved: "Saved as kiosk-lobby.toml in the Team share.", head: head("Advanced", "The left side is saved in the connection. The right side is yours alone, kept on this computer.") }, [
  toggle(false, "Only connect when encrypted", "Stops instead of asking"),
  group("Certificate authority", field({ v: "Trusted by this system", list: true }), "Or a file you choose."),
  group("Settings this version does not know", field({ ro: true, mono: true, v: "vnc.jpeg_quality" }), "Kept in the file unchanged, for a newer Asya Connect."),
], [
  note("tri", "warn", ['<div class="ui-strong">Off until you allow it on this computer</div><div class="ui s" style="margin-top:6px">These settings from the Team share act on your computer:</div>', list, btn("Allow on this computer"), hint("Asked again whenever one of them changes.")]),
  group("Picture", field({ v: 'Automatic <span class="m">· as in Settings</span>', list: true })),
  group("Colours", seg(["All", "256"], 0)),
  toggle(true, "Draw the mouse pointer here", "Quicker to follow on a slow line"),
]) });
