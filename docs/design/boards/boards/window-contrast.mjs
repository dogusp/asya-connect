// G3: the app for people who asked their system for more contrast.
import { at, btn, btns, icon, item, question, sp, window } from "../kit/kit.mjs";

const dialog = question({ w: 470, ic: "trash", icColor: "neg", title: "Delete the folder Staging?" },
  '<div class="body s">Staging holds 3 connections and 1 folder. Everyone who uses the Team share loses them too. Undo brings everything back for 8 seconds.</div>',
  btns([btn("Open folder"), sp, btn("Delete all", { kind: "neg" }), btn("Cancel", { kind: "accent", key: "Enter", focus: true })]));
const half = (attrs, os) => `<div ${attrs} data-part style="position:relative;width:600px;height:380px;overflow:hidden;border-right:1px solid var(--bstrong);border-radius:8px">${window({ os, style: "height:380px", float: `<div class="veil"></div>${at(64, 76, dialog)}` })}</div>`;

const tokens = [["win", "pane", "raised", "term"], ["text", "tfg"], ["soft"], ["muted"], ["faint", "border", "bstrong"], ["accent"], ["on"], ["sel", "seli"], ["pos"], ["warn"], ["neg"]];
const values = { dark: ["#000000", "#ffffff", "#ffffff", "#c9cfd8", "#9aa3b2", "#62a9ef", "#000000", "#203f5f", "#36c888", "#feca6e", "#ff8080"], light: ["#ffffff", "#000000", "#232831", "#3a414c", "#565d6a", "#004a94", "#ffffff", "#bfd2e6", "#0b5232", "#663f00", "#a11620"] };
const fresh = { dark: [0, 10], light: [1, 5, 8, 9] };
const swatch = (theme, n) => `<span class="row" style="width:132px;gap:8px"><span style="width:16px;height:16px;border-radius:4px;border:1px solid var(--faint);background:${values[theme][n]}"></span><span class="mono ${fresh[theme].includes(n) ? "t" : "s"}" style="font-size:12px;${fresh[theme].includes(n) ? "font-weight:500" : ""}">${values[theme][n]}</span>${fresh[theme].includes(n) ? '<span class="small m">new</span>' : ""}</span>`;
const table = `<div class="table" style="width:600px"><div class="th"><span class="grow">Token</span><span style="width:132px">Dark</span><span style="width:132px">Light</span></div>${tokens.map((t, n) => `<div class="td" style="min-height:31px"><span class="mono t grow" style="font-size:12px">${t.join(" · ")}</span>${swatch("dark", n)}${swatch("light", n)}</div>`).join("")}</div>`;
const line = (a, b) => `<div class="cols">${[a, b].map((x) => `<div class="c">${x}</div>`).join("")}</div>`;

export default `<div class="sheet" data-lint style="padding-left:24px;padding-right:24px"><div class="title-l">More contrast</div><div class="body m" style="margin-top:2px">When the system asks for it, or Settings › Appearance › Contrast says More. Text 7:1, edges and marks 4.5:1.</div>
${line(item("More contrast, dark", half('data-theme="dark" data-contrast="more"')), item("More contrast, light", half('data-theme="light" data-contrast="more"')))}
${line(item("Windows, with its contrast theme “Night sky”", half('data-theme="night-sky"', "windows")), item("The values: existing tokens moved one step, and the new ones", table))}</div>`;
