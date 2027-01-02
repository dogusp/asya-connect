// E1: what RDP's picture costs on a slow line.
import { choice, col, editor, field, group, head, hint, icon, toggle, window } from "../kit/kit.mjs";

export default window({ treeSel: "win-jump", over: editor({ proto: "rdp", page: "Performance", crumb: "Team › Production", saved: "Saved as win-jump.toml in the Team share.", head: head("Performance", "Yours alone: kept on this computer, not in the Team share.") }, [
  group("Picture", col([
    choice(true, 'Automatic <span class="m" style="font-weight:400">· as in Settings</span>', "Follows the speed of the line"),
    choice(false, "Best picture", "For a fast network"),
    choice(false, "Least data", "For a slow or paid line: fewer colours, no effects"),
  ], { gap: 7 })),
  group("Most pictures a second", field({ v: "As the server sends them", list: true })),
], [
  group("What the remote desktop draws", col([toggle(true, "Wallpaper"), toggle(true, "Window contents while dragging"), toggle(false, "Animations"), toggle(true, "Window shadows and see-through")], { gap: 12 }), "", { sec: true }),
  `<div style="margin-top:-8px">${hint("Smooth text is always on.")}</div>`,
  `<div class="small m">Changes take effect when you connect again.</div>`,
  `<div class="sepl"></div>`,
  `<div class="row small s" style="gap:8px"><span class="m">${icon("info")}</span>Video: decoded by your graphics card</div><div class="link small" style="margin:-12px 0 0 24px">Settings › Sessions</div>`,
]) });
