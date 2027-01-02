// The connecting card and its neighbours (connecting.png, auth-failed.png).
import { icon, sessionHead, statusBar, window } from "./kit.mjs";

/** What a server said, folded or open. */
export const says = (name, text) => `<div class="says">${icon("chevron", { size: 12, turn: text ? 90 : 0 })}${name} says</div>${text ? `<div class="card m12 t" style="margin-top:8px;padding:9px 12px;white-space:pre-wrap">${text}</div>` : ""}`;
/** The window with a card in place of db-primary's session. */
export const inPlace = (mark, card, status) => window({
  tabs: [{ b: "SSH", t: "web-01" }, { b: "SSH", t: "db-primary", on: true, mark }, { b: "RDP", t: "win-jump" }], treeSel: "db-primary", marks: { "db-primary": mark },
  head: sessionHead({ ic: "shieldAsk", icColor: "m", who: "postgres@db-primary", about: "db-primary.example.internal · through bastion-01 · certificate from HashiCorp Vault", buttons: [] }),
  session: `<div style="flex:1;display:flex;align-items:center;justify-content:center">${card}</div>`, status: statusBar(status),
});
