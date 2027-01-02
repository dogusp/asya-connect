// The remote screen's header menus, its bar in full screen and its status bar (F1, F2).
import { badge, icon, key } from "./kit.mjs";

const line = '<span style="width:1px;height:18px;background:var(--border);margin:0 2px"></span>';
const word = (t) => `<span class="ui-strong t nw" style="padding:0 12px">${t}</span>`;
/** parts: words between the name and the pin. */
export const bar = (o) => `<div class="row" style="display:inline-flex;height:38px;background:var(--raised);border:1px solid var(--bstrong);border-radius:8px;padding:0 4px 0 12px;${o.shadow ? "box-shadow:0 8px 24px rgba(0,0,0,.35)" : ""}">${badge(o.b)}<span class="ui-strong t nw" style="padding:0 12px 0 8px">${o.name}</span>${line}${o.parts.map(word).join("")}<span class="ib s">${icon("pin")}</span>${o.minimise === false ? "" : `<span class="ib s">${icon("minimize")}</span>`}<span class="row" style="gap:8px;height:28px;border:1px solid var(--border);border-radius:6px;padding:0 8px 0 10px;margin-left:4px"><span class="ui-strong t nw">Leave full screen</span>${key("Ctrl Alt Enter")}</span></div>`;
export const where = {
  there: `Keyboard: win-jump · ${key("Right Ctrl")} lets go`,
  here: "Keyboard: here · click the screen to send it",
  view: "View only · keys stay here",
  partly: "Keyboard: win-jump, without the system's shortcuts",
};
