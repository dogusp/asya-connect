#!/usr/bin/env node
// Renders the boards to PNG: node docs/design/boards/render.mjs --out DIR [--html] [board…]
// Needs node and google-chrome (or CHROME=/path), nothing else, and uses no network.
// See README.md.
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { drawSigns } from "./kit/icons.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const args = process.argv.slice(2);
const take = (flag) => { const i = args.indexOf(flag); return i < 0 ? undefined : args.splice(i, 2)[1]; };
const out = take("--out");
const keepHtml = args.includes("--html") && args.splice(args.indexOf("--html"), 1).length > 0;
if (!out) { console.error("usage: render.mjs --out DIR [--html] [board…]"); process.exit(2); }
const dir = resolve(out);
mkdirSync(dir, { recursive: true });

// The tokens of kit.css are those of Theme.qml, or nothing is rendered.
const css = readFileSync(join(here, "kit/kit.css"), "utf8");
const qml = readFileSync(join(here, "../../../app/qml/Theme.qml"), "utf8");
for (const [, name, dark, light] of qml.matchAll(/property color (\w+): dark \? "(#\w+)" : "(#\w+)"/g))
  for (const [theme, want] of [["dark", dark], ["light", light]]) {
    const block = css.split(`[data-theme="${theme}"] {`)[1].split("}")[0];
    const have = block.match(new RegExp(`--${name}: (#\\w+);`))?.[1];
    if (have !== want) { console.error(`kit.css: --${name} (${theme}) is ${have}, Theme.qml has ${want}`); process.exit(1); }
  }

const all = readdirSync(join(here, "boards")).filter((f) => f.endsWith(".mjs")).map((f) => f.slice(0, -4)).sort();
const names = args.length ? args : all;
for (const n of names) if (!all.includes(n)) { console.error(`no board called ${n}`); process.exit(2); }

// Runs inside the page: text that is cut without saying so, text over text, text outside its frame,
// and text under 4.5:1 (WCAG AA). Unavailable controls carry data-off and are left out of the last.
const lint = () => {
  const found = [];
  const rgb = (c) => { const m = c.match(/[\d.]+/g).map(Number); return { r: m[0], g: m[1], b: m[2], a: m[3] ?? 1 }; };
  const lum = ({ r, g, b }) => { const f = (v) => { v /= 255; return v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; }; return .2126 * f(r) + .7152 * f(g) + .0722 * f(b); };
  const back = (e) => { for (; e; e = e.parentElement) { const c = rgb(getComputedStyle(e).backgroundColor); if (c.a > .9) return c; } return { r: 255, g: 255, b: 255 }; };
  for (const root of document.querySelectorAll("[data-lint]")) {
    const rects = [], box = root.getBoundingClientRect();
    const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (walk.nextNode()) {
      const node = walk.currentNode, text = node.textContent.trim(), e = node.parentElement;
      const part = e.closest("[data-part]");
      if (!text || part && part !== root && !part.contains(root)) continue;
      const range = document.createRange(); range.selectNodeContents(node);
      const clip = e.closest(".cut");
      for (const r of range.getClientRects()) {
        if (e.closest("[data-scroll]") && r.bottom > e.closest("[data-scroll]").getBoundingClientRect().bottom) continue;
        if (r.right > box.right + 1 && !clip || r.bottom > box.bottom + 1) found.push(`outside its frame: "${text.slice(0, 50)}"`);
        if (!e.closest("[data-over]")) rects.push({ text, r, node });
      }
      let p = e; while (p && p !== root) { const s = getComputedStyle(p); if (s.overflow === "hidden" && !p.closest(".cut,[data-scroll]")) { const pr = p.getBoundingClientRect(), t = range.getBoundingClientRect(); if (t.bottom > pr.bottom + 1 || t.right > pr.right + 1) found.push(`clipped: "${text.slice(0, 50)}"`); } p = p.parentElement; }
      if (!e.closest("[data-off]")) {
        const c = rgb(getComputedStyle(e).color), a = lum(c), d = lum(back(e)), ratio = (Math.max(a, d) + .05) / (Math.min(a, d) + .05);
        if (ratio < 4.5) found.push(`contrast ${ratio.toFixed(2)}: "${text.slice(0, 50)}"`);
      }
    }
    for (const e of root.querySelectorAll(".cut")) if (!(e.closest("[data-part]") && !e.closest("[data-part]").contains(root)) && e.scrollWidth > e.clientWidth + 1 && !e.closest("[data-cut]") && !e.hasAttribute("data-cut")) found.push(`cut: "${e.textContent.trim().slice(0, 60)}"`);
    for (const e of root.querySelectorAll("[data-cut]")) if (!(e.closest("[data-part]") && !e.closest("[data-part]").contains(root)) && e.scrollWidth > e.clientWidth + 1 && !e.hasAttribute("data-long")) found.push(`cut in a cell: "${e.textContent.trim().slice(0, 60)}"`);
    for (let i = 0; i < rects.length; i++) for (let j = i + 1; j < rects.length; j++) {
      const a = rects[i].r, c = rects[j].r, w = Math.min(a.right, c.right) - Math.max(a.left, c.left), h = Math.min(a.bottom, c.bottom) - Math.max(a.top, c.top);
      if (w > 2 && h > 5 && rects[i].node !== rects[j].node) found.push(`over each other: "${rects[i].text.slice(0, 40)}" and "${rects[j].text.slice(0, 40)}"`);
    }
    for (const e of root.querySelectorAll(".page,.fb")) if (e.scrollHeight > e.clientHeight + 1) found.push(`the page is ${e.scrollHeight - e.clientHeight} px too high`);
  }
  return [...new Set(found)];
};

// Chrome over its debugging pipe (file descriptors 3 and 4): one process for all pictures.
const profile = mkdtempSync(join(tmpdir(), "asya-boards-"));
const chrome = spawn(process.env.CHROME ?? "google-chrome", ["--headless=new", "--remote-debugging-pipe", `--user-data-dir=${profile}`, "--allow-file-access-from-files", "--no-first-run", "--disable-background-networking", "--disable-component-update", "--disable-sync", "--host-resolver-rules=MAP * ~NOTFOUND", "--hide-scrollbars", "--force-device-scale-factor=1", "about:blank"], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
let id = 0, buffer = "";
const waiting = new Map(), events = [];
chrome.stdio[4].on("data", (d) => {
  buffer += d;
  for (let i; (i = buffer.indexOf("\0")) >= 0; buffer = buffer.slice(i + 1)) {
    const m = JSON.parse(buffer.slice(0, i));
    if (m.id) { const w = waiting.get(m.id); waiting.delete(m.id); m.error ? w.no(new Error(m.error.message)) : w.yes(m.result); }
    else for (const e of events.splice(0)) e.name === m.method ? e.yes() : events.push(e);
  }
});
const send = (method, params = {}, sessionId) => new Promise((yes, no) => { waiting.set(++id, { yes, no }); chrome.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + "\0"); });
const event = (name) => new Promise((yes) => events.push({ name, yes }));

let bad = 0;
try {
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  const s = (m, p) => send(m, p, sessionId);
  const run = async (f) => { const r = await s("Runtime.evaluate", { expression: `(${f})()`, returnByValue: true, awaitPromise: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description); return r.result.value; };
  await s("Page.enable");
  for (const name of names) {
    const { default: html } = await import(pathToFileURL(join(here, "boards", `${name}.mjs`)).href);
    for (const theme of ["dark", "light"]) {
      const file = join(keepHtml ? dir : profile, `${name}${theme === "light" ? "-light" : ""}.html`);
      writeFileSync(file, `<!DOCTYPE html><html lang="en" data-theme="${theme}"><meta charset="utf-8"><title>${name}</title><link rel="stylesheet" href="${pathToFileURL(join(here, "kit/kit.css"))}"><body>${drawSigns(html)}</body></html>`);
      await s("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
      const loaded = event("Page.loadEventFired");
      await s("Page.navigate", { url: pathToFileURL(file).href });
      await loaded;
      const height = await run(async () => { await document.fonts.ready; return Math.ceil(document.body.getBoundingClientRect().height); });
      await s("Emulation.setDeviceMetricsOverride", { width: 1280, height, deviceScaleFactor: 1, mobile: false });
      const { data } = await s("Page.captureScreenshot", { format: "png" });
      const png = join(dir, `${name}${theme === "light" ? "-light" : ""}.png`);
      writeFileSync(png, Buffer.from(data, "base64"));
      const found = await run(lint);
      console.log(`${png} 1280×${height}`);
      for (const f of found) { bad++; console.log(`  ${f}`); }
    }
  }
} finally {
  chrome.kill();
  await new Promise((r) => chrome.once("exit", r));
  rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
}
process.exitCode = bad ? 1 : 0;
