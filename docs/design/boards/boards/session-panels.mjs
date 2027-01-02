// I2: the tunnels of a session, its log, the menus, and more tabs than fit.
import { btn, btns, cols, field, gap, icon, iconBtn, item, mark, menu, mono, prompt, row, seg, sheet, small, sp, sw, tab, tag, terminal, tree, sessionHead } from "../kit/kit.mjs";

const link = (t) => `<span class="link">${t}</span>`;
const tun = (m, ends, about, state, on, o = {}) => `<div style="padding:9px 15px;border-bottom:1px solid var(--border)"><div class="row" style="gap:10px;align-items:flex-start"><span style="margin-top:6px;line-height:0">${mark(m)}</span><div class="grow" style="min-width:0"><div class="m12 t nw" style="line-height:18px">${ends}</div><div class="small m">${about}</div><div class="small" style="margin-top:1px">${state}</div></div>${o.end ?? sw(on)}</div></div>`;
const panel = (inner) => `<div class="menu" style="width:420px;padding:0;overflow:hidden">${inner}</div>`;
const line = (t, s, bad) => `<div class="row" style="gap:0;align-items:flex-start;padding:2px 0"><span class="m" style="width:84px;flex:none">${t}</span><span class="${bad ? "neg" : "t"}" style="width:20px;flex:none;line-height:0;padding-top:2px">${bad ? icon("tri", { size: 13 }) : ""}</span><span class="${bad ? "neg" : "t"}">${s}</span></div>`;
const log = `<div class="dialog" style="width:820px;height:560px;display:flex;flex-direction:column;overflow:hidden"><div class="fh"><div class="title-s grow">Log of web-01</div>${iconBtn("close", { cls: "s" })}</div><div style="padding:16px 20px;flex:1;display:flex;flex-direction:column;gap:12px"><div class="row" style="gap:12px">${seg(["Plain", "Everything"], 0)}<span class="grow"></span>${field({ icon: "filter", ph: "Filter", w: 240 })}</div><div class="card m12 grow" style="padding:11px 15px">${[
  ["10:41:05", "Looking for bastion-01.example.internal"], ["10:41:05", "Connected to bastion-01 in 18 ms"], ["10:41:06", "bastion-01: host key matches the saved one"], ["10:41:06", "bastion-01: signed in as deploy with team-deploy"], ["10:41:06", "Opening the way to web-01.example.internal:22"], ["10:41:07", "Host key matches the saved one"], ["10:41:07", "The server accepts: public key"], ["10:41:07", "Signed in as deploy with team-deploy"], ["10:41:07", "Tunnel open: 127.0.0.1:5432 to db-primary.example.internal:5432"], ["10:41:07", "Tunnel failed: web-01 refused to open port 9000", true], ["10:41:08", "Terminal open, 132×38"]].map((l) => line(...l)).join("")}</div>${small("No passwords, keys or session content are in it. Host and user names are.")}</div><div class="ff">${[btn("Copy"), btn("Save as…"), btn("Close", { kind: "accent", focus: true, style: "margin-left:auto" })].join("")}</div></div>`;
const M = (items, w = 276) => menu(items, { w });
const names = [["SSH", "web-01"], ["SSH", "web-02"], ["SSH", "db-primary"], ["SSH", "db-replica"], ["RDP", "win-jump"], ["SSH", "build-01"], ["SSH", "build-02"], ["VNC", "kiosk-lobby"], ["SSH", "cache-01"]];
const strip = `<div class="strip narrow" style="border:1px solid var(--border);border-bottom:0;width:1206px;padding:0 8px;display:flex;align-items:flex-end;gap:2px"><span style="align-self:center">${iconBtn("left", { cls: "s" })}</span><div class="row" style="gap:2px;align-items:flex-end;position:relative;top:1px">${names.slice(0, 8).map(([b, t], n) => tab({ b, t, on: n === 4, w: 110, bell: n === 5, mark: n === 6 ? "lost" : n === 1 ? "ring" : "on" })).join("")}</div><span style="align-self:center">${iconBtn("chevron", { cls: "s" })}</span><span style="align-self:center">${iconBtn("plus", { cls: "s" })}</span><span class="tb" style="align-self:center;margin-left:auto;display:inline-flex;align-items:center;gap:6px;white-space:nowrap"><span class="nw">All tabs (14)</span>${icon("down", { size: 12 })}</span></div>`;

export default sheet("Panels and menus of a session", "The tunnels and the log of a session, every menu, and more tabs than fit.", cols([
  item("The header counts the open tunnels", `<div style="border:1px solid var(--border);border-bottom:0;width:1206px">${sessionHead({ buttons: ["Files", "Tunnels 2", "Split", "Search"] })}</div>`),
  item("Nothing comes back from the server: the header says so, and the session goes on", `<div style="border:1px solid var(--border);border-bottom:0;width:1206px">${sessionHead({ about: 'web-01.example.internal · through bastion-01 · host key ED25519 verified <span class="warn">· no answer for 20 s</span>' })}</div>`),
  item("In the terminal: a shell that ended with a mistake, and one that was made again after a loss", `<div style="border:1px solid var(--border);width:1206px;background:var(--term)">${terminal({ lines: [prompt + "exec ./start.sh", "bash: ./start.sh: No such file or directory", '<span class="d">── Ended with status 127 · Enter closes this tab ──</span>', "", '<span class="d">── Connection lost 10:41 · connected again 10:42 ──</span>', prompt + '<span class="cur"></span>'] })}</div>`),
]), cols([
  item("Tunnels, under its button", panel([
    tun("on", "127.0.0.1:5432 → db-primary…:5432", "Database · 2 connections · 1.4 MB", '<span class="pos">Open</span>', true),
    tun("on", "127.0.0.1:8080 → 127.0.0.1:80", "Added for this session · no connections", `<span class="pos">Open</span> · ${link("Save in the connection")}`, true),
    tun("off", "SOCKS 127.0.0.1:1080", "Proxy for the browser", '<span class="m">Off</span>', false),
    tun("warn", "127.0.0.1:5433 → db-replica…:5432", "Replica", `<span class="warn">Port 5433 is taken by another program.</span> ${link("Use 5434")}`, true),
    tun("failed", "web-01:9000 → 127.0.0.1:3000", "Callback while developing", '<span class="neg">web-01 refused to open port 9000.</span>', true),
    tun("off", "127.0.0.1:6379 → cache-01…:6379", "Cache", '<span class="m">Off until you allow it</span>', false, { end: btn("Allow…", { size: "sm" }) }),
    `<div class="row" style="padding:9px 11px">${btn("Add a tunnel…", { size: "md" })}${btn("Edit in the connection…", { kind: "plain", size: "md" })}</div>`].join(""))),
], [
  item("Without one", panel(`<div style="padding:15px">${`<div class="ui s">No tunnels. A tunnel lets a program here reach something web-01 can reach.</div>`}<div class="row" style="gap:8px;margin-top:12px">${btn("Add a tunnel…", { size: "md" })}</div></div>`)),
  item("The other states of a tunnel", panel([
    tun("on", "*:8443 → 127.0.0.1:443", "For everyone on your network · no connections", '<span class="pos">Open</span> · If others can\'t reach it, allow Asya Connect in this computer\'s firewall.', true),
    tun("ring", "127.0.0.1:5432 → db-primary…:5432", "Database", '<span class="s">Waits for the connection</span>', true),
    tun("warn", "127.0.0.1:5432 → db-primary…:5432", "Database · 2.1 GB", '<span class="warn">This tunnel has 256 connections open. New ones wait.</span>', true),
    tun("warn", "127.0.0.1:5432 → db-primary…:5432", "Database · no connections", '<span class="warn">db-primary refused the last connection, says web-01.</span>', true),
  ].join("").replace(/border-bottom:1px solid var\(--border\)(?!.*border-bottom)/s, ""))),
  item("Open all, when there are more than 10", `<div class="dialog q" style="width:500px"><div class="title-m">Open all 12 connections of Production?</div>${btns([sp, btn("Cancel", { focus: true }), btn("Open all")])}</div>`),
]), cols([
  item("Show log", log),
], [
  item("All tabs", menu([{ t: "web-01", mark: "on" }, { t: "web-02", mark: "ring", h: "Connecting" }, { t: "db-primary", mark: "on" }, { t: "db-replica", mark: "on" }, { t: "win-jump", mark: "on", sel: true }, { t: "build-01", mark: "on", h: "Rang" }, { t: "build-02", mark: "lost", h: "Connection lost" }, { t: "kiosk-lobby", mark: "on" }, ...["cache-01", "git-mirror", "bastion-01", "personal-vps", "nas", "win-build"].map((t) => ({ t, mark: "on" }))], { w: 282 }))
]), cols([
  item("The menu at the right of the title bar", M([{ t: "New connection…", k: "Ctrl N" }, { t: "New folder" }, { t: "Import connections…", k: "Ctrl I" }, "-", { t: "Connection list", on: true }, "-", { t: "Settings…", k: "Ctrl ," }, { t: "Keyboard shortcuts", k: "Ctrl Shift ?" }, { t: "Guide" }, { t: "About Asya Connect" }, "-", { t: "Quit" }])),
], [
  item("“…” of an SSH session", M([{ t: "Copy everything" }, { t: "Save the output…" }, { t: "Clear scrollback" }, "-", { t: "Duplicate session" }, { t: "Connect as someone else…" }, { t: "Reconnect", k: "Ctrl Shift R" }, "-", { t: "Show log" }, { t: "Edit connection…", k: "Alt Enter" }, { t: "Disconnect" }])),
], [
  item("A tab", M([{ t: "Duplicate session" }, { t: "Move to a split" }, { t: "Reconnect", k: "Ctrl Shift R" }, "-", { t: "Close", k: "Ctrl Shift W" }, { t: "Close the others" }, { t: "Close the lost ones" }])),
], [
  item("A folder in the list", M([{ t: "New connection here…", k: "Ctrl N" }, { t: "New folder" }, { t: "Open all (12)" }, "-", { t: "Rename", k: "F2" }, { t: "Move to…" }, { t: "Delete", k: "Delete", neg: true }, "-", { t: "Import notes…" }, { t: "Properties…", k: "Alt Enter" }])),
]), cols([
  item("More tabs than fit: they shrink, then the strip scrolls. build-01 rang, build-02 is lost, web-02 connects", strip),
]));
