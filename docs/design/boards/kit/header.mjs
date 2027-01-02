// The session header with its warnings (boards header-warnings and isolation).
import { icon, sessionHead } from "./kit.mjs";

/** The warnings' button: words, or a number of them. open draws it pressed. */
export const warning = (t, o = {}) => ({ t: `<span class="warn nw" style="display:flex;align-items:center;gap:6px${o.open ? ";background:var(--seli);border-radius:6px;padding:0 8px;margin:0 -8px" : ""}">${icon("tri", { size: 14 })}${t}${o.menu ? icon("down", { size: 12 }) : ""}</span>` });
/** A header of a given width in a frame; warn is the text of its warning. */
export const head = (o) => `<div style="border:1px solid var(--border);border-bottom:0;width:${o.w}px">${sessionHead({ ...o, ic: o.ic ?? (o.warn === "partly isolated" ? "shieldOpen" : "shieldOk"), icColor: o.icColor ?? (o.warn === "partly isolated" ? "warn" : "pos"), buttons: [...(o.warn ? [warning(o.warn, { menu: o.menu, open: o.open })] : []), ...(o.buttons ?? ["Files", "Tunnels", "Split", "Search"])] })}</div>`;
export const tip = (t) => `<div class="tip" style="margin-top:6px">${t}</div>`;
