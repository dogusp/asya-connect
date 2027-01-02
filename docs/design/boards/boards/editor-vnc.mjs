// E3: a VNC connection's basic page.
import { check, col, editor, field, group, mono, seg, toggle, two, window } from "../kit/kit.mjs";
import { encryption } from "../kit/vnc.mjs";

export default window({ treeSel: "kiosk-lobby", over: editor({ proto: "vnc", page: "General", crumb: "Team › Production", saved: "Saved as kiosk-lobby.toml in the Team share.", gap: 13 }, [
  group("Protocol", seg(["SSH", "RDP", "VNC"], 2)),
  group("Name", field({ v: "kiosk-lobby" })),
  two(group("Host", field({ v: "kiosk-lobby.example.internal" })), group("Port", field({ v: "5901" })), { gap: 10, b: "width:88px" }),
  group("User name", field({ ph: "Only if the server asks" })),
  group("Sign in with", field({ v: `${mono("kiosk-vnc")} · My vault`, list: true })),
  group("Through a jump host", field({ v: "bastion-01", list: true }), "You → bastion-01 → kiosk-lobby. The SSH connection encrypts it."),
], [
  group("Screen", col([seg(["Scale to window", "Actual size"], 0), toggle(false, "View only", "You see it, and your keys and mouse stay here"), toggle(true, "Let others stay connected", "Off: whoever is connected is sent away")], { gap: 14 })),
  group("Share with the remote computer", check(false, "Clipboard", "Text only, both ways"), "", { sec: true }),
  group("Encryption", encryption.tunnel()),
]) });
