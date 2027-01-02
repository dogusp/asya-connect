// E2: RDP for gateways, farms and servers that need something special.
import { btn, editor, field, gap, group, head, hint, note, row, seg, toggle, two, window } from "../kit/kit.mjs";

export default window({ treeSel: "win-jump", over: editor({ proto: "rdp", page: "Advanced", crumb: "Team › Production", saved: "Saved as win-jump.toml in the Team share.", head: head("Advanced", "For special cases. Saved in the connection.") }, [
  two(group("Sign in to the gateway with", field({ v: "The same as the connection", list: true })), group("Gateway port", field({ v: "443" })), { b: "width:88px" }),
  group("Load balancing info", field({ mono: true }), "From the .rdp file of a Remote Desktop farm."),
  group("Keyboard layout", field({ v: "As on this computer", list: true })),
  toggle(false, "Administrative session", "For a server whose sessions are all taken. Needs administrator rights."),
  toggle(false, "Insist on Network Level Authentication", "Without it, a server that has none shows its own sign-in screen. The certificate is checked either way."),
], [
  note("check", "pos", ['<div class="ui-strong">Allowed on this computer on 2 December</div>', hint("Shares a folder with win-jump", { style: "margin-top:3px" })], { center: true, end: btn("Withdraw", { size: "md" }) }),
  group("Also share", toggle(false, "Microphone", "win-jump hears this computer"), "", { sec: true }),
  group("The folder it shares", [row([`<div class="grow">${field({ v: "~/Shared/win-jump", mono: true })}</div>`, btn("Choose…", { style: "height:32px" })]), gap(8), seg(["Read and change", "Only read"], 0)], "Yours alone"),
  group("Settings this version does not know", field({ ro: true, mono: true, v: "rdp.redirect_webcam" }), "Kept in the file unchanged, for a newer Asya Connect."),
]) });
