// The cards about host keys: host-key-new.png, host-key-changed.png and what stands beside them.
import { body, btn, btns, card, field, hint, icon, mono, question, row, sep, small, sp } from "./kit.mjs";

export const side = (label, color, fp, about, first) => `<div class="row" style="gap:0;align-items:flex-start;padding:12px 14px;${first ? "" : "border-top:1px solid var(--border)"}"><span class="small ${color}" style="width:96px;flex:none">${label}</span><div class="grow"><div class="m13 t wrap">${fp}</div><div class="small m" style="margin-top:3px">${about}</div></div></div>`;
export const sides = (...x) => `<div class="card" style="padding:0;margin:18px 0 14px">${x.join("")}</div>`;
export const say = (ic, color, text) => `<div class="row small ${color === "warn" ? "warn" : "s"}" style="gap:8px;align-items:flex-start;margin-bottom:8px"><span class="${color}" style="margin-top:1px">${icon(ic, { size: 14 })}</span><span>${text}</span></div>`;

/** A new key: name, host, under (a line under the text), print, lines (before the command), after (after it). */
export const newKey = (o) => question({ title: `First connection to ${o.name}`, ic: "shieldAsk", shadow: o.shadow },
  body(`${o.under ?? ""}Asya Connect hasn't seen ${mono(`${o.host ?? o.name + ".example.internal"}`, "t nw")} before. Compare this fingerprint with the one your administrator gave you.`),
  card([row(['<span class="small m grow">ED25519 key · SHA-256 fingerprint</span>', btn("Copy", { size: "sm" })]), `<div class="wrap t" style="font:400 14px/20px 'Ubuntu Sans Mono';margin-top:6px">SHA256:${o.print}</div>`], { style: "margin:16px 0 14px;padding:11px 15px 14px" }),
  o.lines ?? "", small(`On the server itself: ${mono("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", "t")}`), o.after ? small(o.after) : "",
  btns([btn("Trust once, don't save", { kind: "plain flush" }), sp, btn("Cancel", { focus: true }), btn("Trust and connect", { kind: "accent" })]),
  sep(16), small("Saved in Asya Connect's own known hosts. Your ~/.ssh/known_hosts is read, never changed."));

/** Replacing needs the name typed. */
export const typed = (name, what = "To replace the saved key, type") => sep(16) + `<div class="lab">${what} ${name}</div>` + row([`<div class="grow">${field({ ph: name })}</div>`, btn("Replace key and connect", { off: true, style: "height:32px" })]);
export const closeRow = (...first) => btns([...first, sp, btn("Close", { kind: "accent", key: "Enter", focus: true })], { style: "margin-top:18px" });
export { hint };
