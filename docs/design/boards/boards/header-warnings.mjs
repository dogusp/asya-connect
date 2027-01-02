// What the session header warns of for as long as the session lasts (docs/SSH.md 7.6), and where that goes in a narrow tab.
import { cols, icon, item, menu, sheet, small } from "../kit/kit.mjs";
import { head, tip } from "../kit/header.mjs";

const wide = "web-01.example.internal · through bastion-01 · host key ED25519 verified";
const words = [
  ["signed in without your key", "Signed in without your key", "web-01 let you in without asking for it. If it now asks for a password or passphrase in the terminal, that is the server asking."],
  ["older host key", "Older host key", "web-01 proves who it is with SHA-1."],
  ["full access to your screen", "Full access to your screen", "Programs on web-01 can read everything you type."],
  ["partly isolated", "Partly isolated", "You allowed weaker isolation in Settings › Security."],
];
const list = `<div class="menu" style="width:400px;padding:12px 15px 4px">${words.slice(0, 3).map(([, t, about]) => `<div class="row" style="gap:10px;align-items:flex-start;margin-bottom:12px"><span class="warn" style="margin-top:1px">${icon("tri")}</span><div class="grow"><div class="ui-strong t">${t}</div>${small(about, { cls: "s" })}</div></div>`).join("")}</div>`;

export default sheet("Warnings in the session header", "For as long as the session lasts. They are a button between the address and Files, in words, never cut and never moved into “…”.", cols([
  ...words.map(([short, title, about], n) => item(["One of them: its words. Pointing at it, or Enter on it, says the rest", "An older host key, allowed in the connection", "X11 with full access", "Weaker isolation: the shield is open too"][n], [head({ w: 1206, about: wide, warn: short }), tip(`${title} · ${about}`)])),
  item("Without a password or a certificate the first one says so", tip("signed in without your password &nbsp;·&nbsp; signed in without your certificate")),
]), cols([
  item("Two or more: their number, and the list behind it", [head({ w: 640, about: "web-01.example.internal", warn: "3 warnings", menu: true, open: true, buttons: ["Files", "Tunnels"] }), `<div style="margin:6px 0 0 190px">${list}</div>`]),
], [
  item("A narrow tab, under 720: the address is cut first, then Search, Split, Tunnels and Files go into “…”", head({ w: 500, about: "web-01.example.internal", warn: "older host key", buttons: ["Files"] })),
  item("Under 420, as in a split: only the number, also of one", head({ w: 380, about: "web-01.exa…", warn: "1", menu: true, buttons: [] })),
  item("“…” then begins with what went into it", menu([{ t: "Files" }, { t: "Tunnels" }, { t: "Split" }, { t: "Search", k: "Ctrl Shift F" }, "-", { t: "Copy everything" }, { t: "Save the output…" }], { w: 276 })),
]));
