// Parts of the settings pages that stand on a page board and on a sheet of its states.
import { btn, card, icon, row, small, sw } from "./kit.mjs";

/** o.col: inside a column with gaps of 16. */
export const section = (title, sub, o = {}) => `<div class="row" style="gap:8px;margin-bottom:${o.col ? -4 : 10}px;align-items:baseline"><span class="body-strong">${title}</span>${sub ? `<span class="small m">${sub}</span>` : ""}</div>`;
/** A card of one line: what stands at its start, a strong sentence, what is under it, what stands at its end. */
export const stateCard = (left, title, about, end = "", o = {}) => card(row([left, `<div class="grow"><div class="ui-strong t">${title}</div>${about ? small(about) : ""}</div>`, end], { gap: 12 }), { style: `padding:11px 15px;${o.style ?? ""}` });
export const sign = (ic, color) => `<span class="${color}">${icon(ic)}</span>`;
/** Rows of a card, separated. */
export const rows = (list, h = 56) => `<div class="card" style="padding:0 15px">${list.map(([title, about, end], n) => `<div class="row" style="min-height:${h}px;padding:8px 0;gap:12px;${n ? "border-top:1px solid var(--border)" : ""}"><div class="grow"><div class="ui-strong t">${title}</div>${small(about, { style: "line-height:16px" })}</div>${end}</div>`).join("")}</div>`;
export const source = (o) => card(row([
  `<span class="tile" style="align-self:flex-start">${icon(o.ic)}</span>`,
  `<div class="grow"><div class="row" style="gap:8px">${o.field ?? `<span class="body-strong">${o.name}</span>`}</div><div class="m12 s" style="margin-top:3px">${o.path}</div>${o.about ? small(o.about, { style: "margin-top:2px" }) : ""}<div class="row small m" style="gap:6px;margin-top:3px">${o.state}</div>${o.more ?? ""}</div>`,
  `<div class="row" style="align-self:flex-start;gap:5px">${o.button ? btn(o.button, { size: "md" }) : ""}<span class="ib s">${icon("more")}</span></div>`,
], { gap: 14 }), { style: "padding:14px 15px" });
export { sw };
