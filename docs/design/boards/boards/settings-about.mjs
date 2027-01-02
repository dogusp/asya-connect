// D8: the version, a newer one when asked, and whose work is in it.
import { readFileSync } from "node:fs";
import { btn, field, gap, icon, row, scrollbar, settings, small, window } from "../kit/kit.mjs";
import { section, stateCard } from "../kit/settings.mjs";

// The licence as the repository ships it, its lines joined into paragraphs.
const licence = readFileSync(new URL("../../../../app/resources/fonts/LICENCE.txt", import.meta.url), "utf8").slice(0, 1500).replace(/^-+\n|^-+$/gm, "").replace(/([^\n])\n(?!\n|This licence)/g, "$1 ").trim();
const made = [["Ubuntu Sans", "Ubuntu Font Licence 1.0"], ["Qt", "LGPL-3.0"], ["rustls 0.23", "Apache-2.0, ISC, MIT"], ["rustls-pki-types 1", "Apache-2.0, MIT"], ["rustls-webpki 0.103", "ISC"]];

export default window({ over: settings("About", [
  row([`<span class="logo">${icon("terminal", { size: 30, stroke: 1.3 })}</span>`, `<div class="grow"><div class="title-l">Asya Connect</div><div class="ui t" style="margin-top:2px">Version 1.0.0</div></div>`, `<div style="text-align:right">${small("Free software under GPL-3.0-or-later. © The Asya Connect authors.")}<div class="row" style="gap:8px;justify-content:flex-end;margin-top:4px"><span class="m12 s">Linux, Wayland · Qt 6.12 · Flatpak</span>${btn("Copy", { size: "sm" })}</div></div>`], { gap: 16 }),
  gap(18),
  section("New version"),
  stateCard("", "Asya Connect never looks by itself.", "Asks github.com, once, when you press it. GitHub sees your address on the internet, and nothing about you or your connections.", btn("Check for a new version")),
  gap(14),
  row(["Guide", "What changed", "Report a problem", "Source code"].map((t) => btn(t, { end: "out" }))),
  gap(18),
  section("Made with"),
  `<div class="row" style="gap:16px;align-items:stretch;height:266px">
    <div style="width:260px;display:flex;flex-direction:column;gap:8px">${field({ ph: "Filter", icon: "filter" })}<div class="table grow" data-scroll style="position:relative">${made.map(([a, c], n) => `<div style="height:48px;padding:6px 12px;border-top:${n ? 1 : 0}px solid var(--border);${n === 0 ? "background:var(--sel);box-shadow:inset 3px 0 0 var(--accent)" : ""}"><div class="ui t">${a}</div><div class="small ${n === 0 ? "s" : "m"}" style="line-height:16px">${c}</div></div>`).join("")}${scrollbar(4, 60, 3)}</div></div>
    <div class="card grow" data-scroll style="position:relative;padding:12px 20px 12px 15px;overflow:hidden"><div style="position:absolute;right:16px;top:10px">${btn("Copy", { size: "sm" })}</div><div class="m12 s" style="white-space:pre-wrap;padding-right:56px">${licence}</div>${scrollbar(4, 90, 3)}</div></div>`,
]) });
