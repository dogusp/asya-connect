// The form of unlock.png: a large circle, the title under it, the text, the buttons (H1, I5).
import { btn, icon, question } from "./kit.mjs";

export const big = (o, text, ...rest) => question({ shadow: false, w: o.w ?? 500 }, `<div class="bigc ${o.color ?? ""}">${icon(o.ic ?? "usbkey", { size: 24 })}</div><div class="title-l">${o.title}</div>`, text ? `<div class="body s" style="margin-top:12px">${text}</div>` : "", ...rest);
/** A desktop notification. The system draws it; this is its content. */
export const toast = (title, text) => `<div class="toast" style="width:360px"><span class="acc">${icon("terminal", { size: 20 })}</span><div><div class="ui-strong t">${title}</div><div class="small m">${text}</div></div></div>`;
export const cancel = (o = {}) => btn("Cancel", o);
