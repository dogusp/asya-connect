// The card that says how a VNC connection is encrypted (E3, E5).
import { btn, card, icon, row, small } from "./kit.mjs";

const one = (ic, color, title, about, end = "") => card(row([`<span class="${color}">${icon(ic)}</span>`, `<div class="grow"><div class="ui-strong ${ic ? "t" : "m"}">${title}</div>${about}</div>`, end], { gap: 11 }), { style: "padding:10px 12px 11px 15px" });
export const encryption = {
  tunnel: () => one("shieldOk", "pos", "Inside an SSH tunnel", small("Through bastion-01")),
  tls: () => one("shieldOk", "pos", "TLS, certificate pinned", `<div class="m12 s">SHA256:9Kd2…x7Rb</div>${small("On 2 December")}`, btn("Forget", { size: "md" })),
  none: () => one("tri", "warn", "Not encrypted", small("Anyone on the way can read the screen and your keys. A jump host encrypts it.")),
  unknown: () => one("shieldAsk", "m", "Not known yet", small("Asya Connect finds out when it connects.")),
};
