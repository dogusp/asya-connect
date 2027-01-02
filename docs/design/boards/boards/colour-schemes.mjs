// The terminal's colour schemes, each on its own background, and the list they are chosen from.
import { cols, error, field, gap, item, menu, sheet } from "../kit/kit.mjs";
import { schemes, strip } from "../kit/schemes.mjs";

const names = ["black", "red", "green", "yellow", "blue", "magenta", "cyan", "white"];
const square = (c, n) => c
  ? `<span style="flex:1;height:16px;border-radius:3px;background:${c};box-shadow:inset 0 0 0 1px rgba(128,128,128,.45)"></span>`
  : `<span style="flex:1;height:16px;border-radius:3px;border:1px dashed currentColor;font:500 11px/14px 'Ubuntu Sans';text-align:center" title="${names[n % 8]}">?</span>`;
const words = (s, from) => names.slice(1).map((n, i) => `<span style="color:${s.c[from + i + 1] ?? s.fg}">${n}</span>`).join(" ");
// The colours of others stay as their makers chose them, so only ours are checked for contrast.
const shown = (name) => {
  const s = schemes[name];
  return item(name, `<div${s.ours ? "" : " data-off"} style="width:380px;background:${s.bg};color:${s.fg};border:1px solid var(--bstrong);border-radius:8px;padding:13px 15px"><div style="font:400 13px/20px 'Ubuntu Sans Mono';white-space:pre"><span style="color:${s.c[2]}">deploy@web-01</span>:<span style="color:${s.c[4]}">~</span>$ ls releases <span style="display:inline-block;width:7px;height:15px;background:${s.cursor};border-radius:2px;vertical-align:-3px"></span>
${words(s, 0)}
${words(s, 8)}
<span style="background:${s.sel};color:${s.on}">This part is selected</span></div><div class="row" style="gap:4px;margin-top:10px">${s.c.slice(0, 8).map(square).join("")}</div><div class="row" style="gap:4px;margin-top:4px">${s.c.slice(8).map(square).join("")}</div></div>`);
};
const row = (t, o = {}) => ({ t, k: strip(t), ...o });

export default sheet("The terminal's colours", "Normal colours in the first row, bright ones in the second.", cols([
  shown("Graphite dark"), shown("Solarized dark"), shown("Gruvbox dark"), shown("Tango dark"),
], [
  shown("Graphite light"), shown("Solarized light"), shown("Gruvbox light"), shown("Tango light"),
], [
  shown("High contrast dark"), shown("High contrast light"), shown("Nord"),
  item("The list “Colours” in a connection", menu([
    { t: "As in Settings", h: "Graphite, light and dark", on: true }, "-", row("Graphite dark"), row("Graphite light"), row("High contrast dark", { sel: true }), row("High contrast light"), "-",
    row("Gruvbox dark"), row("Gruvbox light"), row("Nord"), row("Solarized dark"), row("Solarized light"), row("Tango dark"), row("Tango light")], { w: 323 })),
  item("A scheme that is no longer there", `<div style="width:323px">${field({ v: "Production red", list: true, err: true })}${error("Not found: using Graphite.")}</div>`),
]));
