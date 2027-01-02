// D4: light or dark, contrast, size, movement.
import { col, field, group, seg, settings, toggle, window } from "../kit/kit.mjs";

// A small window in a theme of its own: the strip, the list, the terminal.
const bar = (w, c, more = "") => `<div style="width:${w}px;height:4px;border-radius:2px;background:var(--${c});${more}"></div>`;
const mini = (theme) => `<div data-theme="${theme}" style="width:100%;height:100%;background:var(--win);display:flex;flex-direction:column">
  <div style="height:16px;border-bottom:1px solid var(--border);display:flex;align-items:flex-end;padding-left:8px"><div style="width:44px;height:12px;border-top:2px solid var(--accent);border-radius:3px 3px 0 0;background:var(--pane)"></div></div>
  <div style="flex:1;display:flex"><div style="width:54px;border-right:1px solid var(--border);padding:8px 6px;display:flex;flex-direction:column;gap:7px">${bar(30, "muted")}<div style="height:9px;margin:-2px;border-radius:2px;background:var(--sel);border-left:2px solid var(--accent)"></div>${bar(34, "muted")}${bar(26, "muted")}</div>
  <div style="flex:1;background:var(--term);padding:8px;display:flex;flex-direction:column;gap:7px"><div style="display:flex;gap:4px">${bar(22, "pos")}${bar(44, "tfg")}</div>${bar(86, "tfg")}${bar(64, "warn")}<div style="display:flex;gap:4px">${bar(22, "pos")}<div style="width:4px;height:8px;margin-top:-2px;background:var(--tfg)"></div></div></div></div></div>`;
const half = `<div style="position:relative;width:100%;height:100%">${mini("light")}<div style="position:absolute;inset:0;clip-path:polygon(56% 0,100% 0,100% 100%,44% 100%)">${mini("dark")}</div></div>`;
const pick = (on, name, art, about) => `<div><div style="width:250px;height:140px;border:1px solid var(--${on ? "accent" : "border"});border-radius:8px;background:var(--${on ? "sel" : "pane"});padding:12px 12px 0;display:flex;flex-direction:column"><div style="height:84px;border:1px solid var(--bstrong);border-radius:5px;overflow:hidden">${art}</div><div class="row grow" style="gap:10px"><span class="rb ${on ? "on" : ""}"></span><span class="ui-strong t">${name}</span></div></div>${about ? `<div class="small m" style="margin-top:6px">${about}</div>` : ""}</div>`;

export const page = (now) => settings("Appearance", [
  `<div class="title-l" style="margin-bottom:16px">Appearance</div>`,
  group("Theme", `<div class="row" style="gap:16px;align-items:flex-start">${pick(true, "As the system", half, now)}${pick(false, "Light", mini("light"))}${pick(false, "Dark", mini("dark"))}</div>`),
  `<div style="height:16px"></div>`,
  `<div class="row" style="gap:24px;align-items:flex-start">`,
  col([
    group("Contrast", seg(["As the system", "More"], 0), "Stronger text and edges."),
    group("Size", field({ v: "As the system", list: true }), "Terminal text has its own size, in Terminal."),
  ], { style: "width:379px" }),
  col([
    group("Movement", toggle(false, "Less movement", 'As the system. No sliding and no turning rings.'), "", { sec: true }),
    group("Connection list", toggle(true, "Show the protocol in front of each name"), "", { sec: true }),
  ], { style: "width:379px;gap:24px" }),
  `</div>`,
]);
// "Now dark" is what the system says: the light picture says "Now light".
export default window({ over: page('<span class="when-dark">Now dark</span><span class="when-light">Now light</span>') });
