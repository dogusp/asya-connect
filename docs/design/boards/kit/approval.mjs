// The approval question (B1) and its variants, shared by the boards approval and approval-questions.
import { b, btn, btns, card, icon, mono, question, tag } from "./kit.mjs";

/** One power: ic, whether it reaches into this computer, the sentence, the exact value, a badge, the old value. */
export const power = (ic, strong, text, value, o = {}) => `<div class="row" style="gap:12px;align-items:flex-start;padding:10px 0"><span class="${strong ? "warn" : "m"}" style="margin-top:1px">${icon(strong ? "tri" : ic)}</span><div class="grow"><div class="ui t">${text}${o.badge ? ` <span style="margin-left:4px">${tag(o.badge, "new")}</span>` : ""}</div>${value ? `<div class="m12 s wrap" style="margin-top:2px">${value}</div>` : ""}${o.was ? `<div class="small m" style="margin-top:2px">Was: ${o.was}</div>` : ""}${o.more ?? ""}</div></div>`;
export const powers = (rows, o = {}) => card(`<div style="margin:-10px 0">${rows.join('<div class="sepl"></div>')}</div>`, { style: `margin:16px 0;${o.style ?? ""}` });
export const sendsCredential = (name, host, where) => `<div class="row" style="gap:12px;align-items:flex-start;margin-bottom:12px;padding:0 16px"><span class="m" style="margin-top:1px">${icon("key")}</span><div class="ui t">Sends your credential ${mono(name)} to ${mono(host)}, ${where}</div></div>`;
export const connecting = { b, btn, btns, question };
