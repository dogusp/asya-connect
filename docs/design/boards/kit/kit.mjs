// The window, the tree, the frames and the controls of Asya Connect as functions that return HTML.
// A board puts them together; kit.css draws them. Nothing here knows the theme.
import { icon } from "./icons.mjs";
export { icon };

const list = (x) => (Array.isArray(x) ? x.join("") : (x ?? ""));
const cls = (...c) => c.filter(Boolean).join(" ");

// ---- Small parts -------------------------------------------------------------------------
export const mono = (s, c = "t") => `<span class="mono ${c}">${s}</span>`;
export const b = (s) => `<span class="ui-strong t" style="font-size:inherit;line-height:inherit">${s}</span>`;
export const key = (s) => `<span class="key">${s}</span>`;
export const tag = (s, c = "") => `<span class="tag ${c}">${s}</span>`;
export const badge = (s) => `<span class="badge">${s}</span>`;
export const mark = (kind = "on") => `<span class="mark ${{ on: "", ring: "ring", lost: "tri", failed: "tri neg", warn: "warn", off: "off" }[kind]}"></span>`;
export const ring = (c = "") => `<span class="spin ${c}"></span>`;
export const progress = (pct, style = "") => `<div class="prog" style="${style}"><i style="width:${pct}%"></i></div>`;
export const sep = (m = 16) => `<div class="sepl" style="margin:${m}px 0"></div>`;
export const gap = (h) => `<div style="height:${h}px;flex:none"></div>`;
export const row = (items, o = {}) => `<div class="row ${o.cls ?? ""}" style="gap:${o.gap ?? 8}px;${o.style ?? ""}">${list(items)}</div>`;
export const col = (items, o = {}) => `<div class="col ${o.cls ?? ""}" style="gap:${o.gap ?? 16}px;${o.style ?? ""}">${list(items)}</div>`;
export const small = (s, o = {}) => `<div class="small ${o.cls ?? "m"}" style="${o.style ?? ""}">${s}</div>`;
export const body = (s, o = {}) => `<div class="body ${o.cls ?? "s"}" style="${o.style ?? ""}">${s}</div>`;
export const scrollbar = (top, height, right = 4) => `<div class="scrollb" style="top:${top}px;height:${height}px;right:${right}px"></div>`;

// ---- Controls ----------------------------------------------------------------------------
/** kind: accent, plain, neg · size: md (28), sm (26) · off, focus, key, icon, busy, end (an icon after) */
export const btn = (label, o = {}) =>
  `<span class="${cls("btn", o.kind, o.size, o.off && "off", o.focus && "focus")}" style="${o.style ?? ""}"${o.off ? " data-off" : ""}>${o.busy ? ring("s14") : ""}${o.icon ? icon(o.icon) : ""}${label}${o.key ? key(o.key) : ""}${o.end ? icon(o.end, { size: 14 }) : ""}</span>`;
export const iconBtn = (name, o = {}) => `<span class="${cls("ib", o.cls)}">${icon(name, o)}</span>`;
export const btns = (items, o = {}) => `<div class="btns" style="${o.style ?? "margin-top:24px"}">${list(items)}</div>`;
export const sp = '<span class="sp"></span>';

const dots = (n) => `<span class="mono" style="letter-spacing:.5px">${"•".repeat(n)}</span>`;
/** A text field or, with list, a list. v value, ph placeholder, suf suffix, hidden (number of dots). */
export const field = (o = {}) => {
  const v = o.hidden ? dots(o.hidden) : o.v ? `<span class="cut">${o.selected ? `<span class="hi">${o.v}</span>` : o.v}</span>` : o.ph ? `<span class="ph cut">${o.ph}</span>` : "";
  const end = o.list ? `<span class="suf">${icon("down")}</span>` : o.eye ? `<span class="suf">${icon("eye")}</span>` : o.suf ? `<span class="suf">${o.suf}</span>` : "";
  return `<div class="${cls("field", o.mono && "mono", o.err && "err", o.off && "off", o.focus && "focus", o.ro && "ro")}" style="${o.w ? `width:${o.w}px;` : ""}${o.style ?? ""}"${o.off ? " data-off" : ""}>${o.icon ? `<span class="m">${icon(o.icon)}</span>` : ""}${o.caret && !o.v && !o.hidden ? '<span class="caret" style="margin:0 -7px 0 0"></span>' : ""}${v}${o.caret && (o.v || o.hidden) ? '<span class="caret"></span>' : ""}${end}</div>`;
};
export const hint = (s, o = {}) => `<div class="hint" style="${o.style ?? ""}">${s}</div>`;
export const error = (s) => `<div class="hint err">${icon("tri", { size: 13 })}<span>${s}</span></div>`;
/** A label, its control, its hint or its error. */
export const group = (label, control, h, o = {}) =>
  `<div style="${o.style ?? ""}">${label ? `<div class="lab ${o.sec ? "sec" : ""}">${label}</div>` : ""}${list(control)}${o.err ? error(o.err) : ""}${h ? hint(h) : ""}</div>`;
export const two = (a, c, o = {}) => `<div class="row" style="gap:${o.gap ?? 12}px;align-items:flex-start"><div style="${o.a ?? "flex:1;min-width:0"}">${a}</div><div style="${o.b ?? "flex:1;min-width:0"}">${c}</div></div>`;
/** items: words, or [word, number] for the counted segment. */
export const seg = (items, active, o = {}) =>
  `<div class="seg ${o.off ? "off" : ""}" style="${o.w ? `width:${o.w}px` : ""}"${o.off ? " data-off" : ""}>${items.map((i, n) => `<span class="${n === active ? "on" : ""}">${Array.isArray(i) ? `${i[0]} <i>${i[1]}</i>` : i}</span>`).join("")}</div>`;
export const cb = (on, o = {}) => `<span class="${cls("cb", on && "on", o.focus && "focus")}">${on ? icon("checkS", { size: 14 }) : ""}</span>`;
export const check = (on, label, h, o = {}) => `<div class="opt" style="${o.style ?? ""}">${cb(on, o)}<div><div class="ui ol t">${label}</div>${h ? hint(h) : ""}</div></div>`;
export const sw = (on, o = {}) => `<span class="${cls("sw", on && "on", o.off && "off", o.focus && "focus")}"><i></i></span>`;
export const toggle = (on, label, h, o = {}) => `<div class="opt ${o.off ? "off" : ""}" style="${o.style ?? ""}"${o.off ? " data-off" : ""}>${sw(on, o)}<div style="margin-top:0"><div class="ui ol ${o.off ? "" : "t"}">${label}</div>${h ? hint(h) : ""}</div></div>`;
export const choice = (on, label, h, o = {}) => `<div class="choice ${on ? "on" : ""}" style="${o.style ?? ""}"><span class="rb ${on ? "on" : ""}"></span><div class="grow"><div class="ui-strong t">${label}</div>${h ? hint(h) : ""}${o.more ?? ""}</div></div>`;

// ---- Cards, notes, tables, menus -----------------------------------------------------------
export const card = (inner, o = {}) => `<div class="card" style="${o.style ?? ""}">${list(inner)}</div>`;
/** A note card: an icon, its colour, the text, and what stands at its end. */
export const note = (ic, color, inner, o = {}) => `<div class="note ${o.center ? "c" : ""} onnote" style="${o.style ?? ""}">${ic ? (ic === "ring" ? ring("s14") : icon(ic, { cls: color })) : ""}<div class="grow">${list(inner)}</div>${o.end ?? ""}</div>`;
/** cols: [{w|grow, t}], rows: arrays of cells. */
export const table = (cols, rows, o = {}) => {
  const c = (cell, n, head) => `<div class="${head ? "" : "cut"}" data-cut style="${cols[n].w ? `width:${cols[n].w}px;flex:none` : "flex:1;min-width:0"};${cols[n].end ? "text-align:right" : ""}">${cell}</div>`;
  const line = (r) => (r.cells ? r : { cells: r });
  return `<div class="table" style="${o.style ?? ""}">${o.nohead ? "" : `<div class="th">${cols.map((x, n) => c(x.t ?? "", n, true)).join("")}</div>`}${rows.map(line).map((r) => `<div class="td ${r.cls ?? ""}" style="min-height:${o.h ?? 44}px;${r.style ?? ""}">${r.cells.map((x, n) => c(x, n)).join("")}</div>`).join("")}</div>`;
};
/** A menu. Items: "-" or {t, k key, on tick, off, sel, neg, sub submenu, h second line}. ticks keeps room for ticks. */
export const menu = (items, o = {}) => {
  const ticks = items.some((i) => i.on);
  const one = (i) => i === "-" ? '<div class="ms"></div>' : i.head ? `<div class="small-strong m" style="padding:8px 10px 4px">${i.head}</div>` :
    `<div class="${cls("mi", i.off && "off", i.sel && "sel", i.neg && "neg", i.h && "two")}"${i.off ? " data-off" : ""}>${ticks ? `<span class="ck">${i.on ? icon("check") : ""}</span>` : ""}<div>${i.mark ? `<span style="display:inline-block;margin-right:8px;vertical-align:1px">${mark(i.mark)}</span>` : ""}${i.t}${i.h ? `<div class="small m" style="line-height:16px${i.mark ? ";margin-left:15px" : ""}">${i.h}</div>` : ""}</div>${i.k ? `<span class="end">${i.k}</span>` : ""}${i.sub ? `<span class="end">${icon("chevron")}</span>` : ""}</div>`;
  return `<div class="menu" style="${o.w ? `width:${o.w}px;` : ""}${o.style ?? ""}">${items.map(one).join("")}</div>`;
};
export const message = (text, acts = [], o = {}) => `<div class="msg" style="${o.style ?? ""}"><span>${text}</span><span class="acts">${list(acts)}${o.close === false ? "" : `<span class="m" style="margin-left:4px">${icon("close")}</span>`}</span></div>`;
export const steps = (items) => items.map(([state, t, d]) => `<div class="step"><span class="dot ${{ ok: "ok", now: "now", bad: "bad", next: "" }[state]}">${state === "ok" ? icon("checkS", { size: 12, stroke: 2.2 }) : state === "bad" ? icon("close", { size: 10, stroke: 2.4 }) : ""}</span><div><div class="ui ${state === "next" ? "m" : "t"}">${t}</div>${d ? `<div class="m12">${d}</div>` : ""}</div></div>`).join("");

// ---- Frames --------------------------------------------------------------------------------
/** A question: 540 wide. ic, icColor for the circle; title; the rest follows. */
export const question = (o, ...inner) => `<div class="dialog q ${o.shadow === false ? "" : "shadow"}" data-lint style="width:${o.w ?? 540}px;${o.style ?? ""}">${o.title ? `<div class="row" style="gap:12px;margin-bottom:${o.tm ?? 16}px">${o.ic ? `<span class="circle ${o.icColor ?? ""}">${icon(o.ic, { size: o.icSize ?? 18 })}</span>` : ""}<div class="title-m">${o.title}</div></div>` : ""}${list(inner)}</div>`;
export const sessionCard = (o, ...inner) => `<div class="scard" data-lint style="${o.w ? `width:${o.w}px;` : ""}${o.style ?? ""}">${o.title ? `<div class="row" style="gap:10px;margin-bottom:12px">${o.ic ? icon(o.ic, { size: 20, cls: o.icColor }) : ""}<div class="title-m">${o.title}</div></div>` : ""}${list(inner)}</div>`;
export const frame = (o, inner, footer) => `<div class="dialog frame shadow" data-lint style="width:${o.w}px;height:${o.h}px;${o.style ?? ""}"><div class="fh"><div class="title-s grow">${o.title}</div>${o.crumb ? `<div class="small m" style="margin-right:12px">${o.crumb}</div>` : ""}${iconBtn("close", { cls: "s" })}</div><div class="fb">${inner}</div>${footer ? `<div class="ff">${list(footer)}</div>` : ""}</div>`;
export const pageList = (w, items, active, o = {}) => `<div class="pl ${o.two ? "two" : ""}" style="width:${w}px">${items.map((i, n) => `<div class="${n === active ? "sel" : ""}">${i}</div>`).join("")}</div>`;

export const settingsPages = ["Sources", "Credentials", "HashiCorp Vault", "Sessions", "Terminal", "Appearance", "Keyboard", "Security", "About"];
export const settings = (page, inner, o = {}) => frame({ title: "Settings", w: 1060, h: 700 }, pageList(220, o.pages ?? settingsPages, (o.pages ?? settingsPages).indexOf(page)) + `<div class="page" style="${o.style ?? ""}">${list(inner)}</div>`);
export const editorPages = { ssh: ["General", "Tunnels", "Terminal", "Files", "Advanced"], rdp: ["General", "Performance", "Advanced"], vnc: ["General", "Advanced"] };
/** The connection editor: proto, page, crumb, left and right columns, head (title and what stands under it). */
export const editor = (o, left, right) => {
  const pages = o.pages ?? editorPages[o.proto];
  const inner = `<div class="page" style="padding:20px 24px">${o.head ?? ""}<div class="row" style="gap:24px;align-items:flex-start"><div class="col" style="width:323px;gap:${o.gap ?? 16}px">${list(left)}</div><div class="col" style="width:323px;gap:${o.gap ?? 16}px">${list(right)}</div></div></div>`;
  return frame({ title: o.title ?? "Edit connection", crumb: o.crumb, w: 920, h: 660 }, pageList(200, pages, o.at ?? pages.indexOf(o.page)) + inner,
    o.footer ?? [btn("Test connection"), `<span class="small m grow">${o.saved}</span>`, btn("Cancel"), btn("Save", { kind: "accent", key: "Ctrl S" })]);
};
export const head = (title, sub) => `<div class="title-s">${title}</div>${sub ? `<div class="small m" style="margin:4px 0 12px">${sub}</div>` : gap(12)}`;

/** The import frame. fmt: index of the format; inner; footer: [hint, button word, unavailable]. */
export const formats = [["~/.ssh/config", "Read automatically"], [".rdp files", "One or more files"], ["Remmina", "~/.local/share/remmina"], ["mRemoteNG", "confCons.xml export"], ["Remote Desktop Manager", ".rdm export, without passwords"], ["CSV", "name, protocol, host, port, user"]];
export const importFrame = (fmt, inner, foot) => frame({ title: "Import connections", w: 960, h: 680 }, pageList(240, formats.map(([a, c]) => `<div>${a}</div><div class="small m">${c}</div>`), fmt, { two: true }) + `<div class="page" style="padding:18px 22px">${list(inner)}</div>`, [`<span class="small m grow">${foot[0]}</span>`, btn("Cancel"), btn(foot[1], { kind: "accent", off: foot[2] })]);

// ---- The window -----------------------------------------------------------------------------
export const defaultTabs = [{ b: "SSH", t: "web-01", on: true }, { b: "SSH", t: "db-primary" }, { b: "RDP", t: "win-jump" }];
export const tab = (t) => `<div class="tab ${t.on ? "on" : ""}" style="${t.w ? `width:${t.w}px` : ""}">${mark(t.mark ?? "on")}${t.bell ? `<span class="warn" style="margin-left:7px">${icon("bell", { size: 13 })}</span>` : ""}${badge(t.b)}<span class="cut grow">${t.t}</span><span class="x m">${icon("close", { size: 14 })}</span></div>`;

const conn = (depth, b, t, o = {}) => ({ depth, b, t, ...o });
const fold = (depth, t, open) => ({ depth, t, fold: true, open });
export const defaultTree = [
  { src: "My connections", kind: "Local folder" }, fold(0, "Home lab", false), conn(0, "SSH", "personal-vps"),
  { src: "Team", kind: "NFS share" }, fold(0, "Production", true), fold(1, "Web", true), conn(2, "SSH", "web-01", { mark: "on" }), conn(2, "SSH", "web-02"),
  fold(1, "Databases", true), conn(2, "SSH", "db-primary", { mark: "on" }), conn(2, "SSH", "db-replica"), conn(1, "RDP", "win-jump", { mark: "on" }), conn(1, "VNC", "kiosk-lobby"), fold(0, "Staging", false),
  { src: "Customer A", offline: true }, conn(0, "RDP", "ca-terminal", { off: true }), conn(0, "SSH", "ca-app-01", { off: true }),
];
/** The tree: sel names the selected row, marks changes the marks by name; a row's `word` stands at its end (tree-marks.png). */
export const tree = (o = {}) => (o.rows ?? defaultTree).map((r) => {
  if (r.src) return `<div class="src"><span>${r.src}</span>${r.offline ? `<span class="kind warn" style="font-weight:500;color:var(--warn)">${icon("lock", { size: 13 })}Offline · read-only</span>` : `<span class="kind">${r.kind}</span>`}</div>`;
  const sel = r.t === (o.sel ?? "web-01"), m = o.marks && r.t in o.marks ? o.marks[r.t] : r.mark;
  return `<div class="${cls("tr", sel && "sel", m && "open", r.off && "off")}" style="padding-left:${r.depth * 16}px"><span class="lead">${r.fold ? icon("chevron", { size: 14, turn: r.open ? 90 : 0 }) : ""}</span>${r.fold ? `<span class="ic">${icon("folder")}</span>` : badge(r.b)}<span class="cut">${r.t}</span>${r.word ? `<span class="end small ${sel ? "t" : "warn"} nw">${r.word}</span>` : ""}${m ? `<span class="end">${mark(m)}</span>` : ""}</div>`;
}).join("");

export const terminal = (o = {}) => {
  const p = '<span class="g">deploy@web-01</span>:<span class="b">~</span>$ ';
  const lines = ['<span class="d">Last login: Wed Dec 16 09:12:44 2026 from 192.0.2.15</span>', p + "systemctl status nginx --no-pager",
    '<span class="g">●</span> nginx.service - A high performance web server and a reverse proxy server', "     Loaded: loaded (/lib/systemd/system/nginx.service; enabled; preset: enabled)",
    '     Active: <span class="g">active (running)</span> since Tue 2026-12-15 22:04:11 UTC; 11h ago', "   Main PID: 1184 (nginx)", "     Memory: 12.4M (peak: 14.1M)", p + "df -h /var",
    "Filesystem      Size  Used Avail Use% Mounted on", "/dev/vda2        40G   27G   12G  70% /", p + "tail -n 3 /var/log/nginx/error.log",
    '<span class="y">2026/12/16 09:10:02 [warn] 1185#1185: *8812 an upstream response is buffered to a temporary file</span>', '<span class="y">2026/12/16 09:11:37 [warn] 1185#1185: *8840 an upstream response is buffered to a temporary file</span>',
    "2026/12/16 09:12:40 [notice] 1184#1184: signal process started", p + '<span class="cur"></span>'];
  return `<div class="term" style="${o.style ?? ""}">${(o.lines ?? lines).join("\n")}</div>`;
};
export const prompt = '<span class="g">deploy@web-01</span>:<span class="b">~</span>$ ';

/** The remote desktop of rdp.png and vnc.png, scaled to w. */
export const remote = (w, h, o = {}) => {
  const k = w / 976, px = (n) => `${Math.round(n * k)}px`, box = (x, y, ww, hh, c, more = "") => `<div style="position:absolute;left:${px(x)};top:${px(y)};width:${px(ww)};height:${px(hh)};background:${c};${more}"></div>`;
  return `<div style="position:relative;overflow:hidden;width:${w}px;height:${h}px;background:${o.vnc ? "#26343d" : "#3f5868"}">${box(70, 60, 430, 270, "#edf1f4", "border-radius:5px")}${box(70, 60, 430, 28, "#d5dbe3", "border-radius:5px 5px 0 0")}${box(88, 106, 258, 10, "#c3cad4", "border-radius:2px")}${box(88, 134, 344, 10, "#c3cad4", "border-radius:2px")}${box(540, 150, 360, 230, "#f6f8fa", "border-radius:5px;box-shadow:0 8px 24px rgba(0,0,0,.35)")}${box(540, 150, 360, 28, "#dee3ea", "border-radius:5px 5px 0 0")}${box(558, 196, 324, 90, "#e3e6ea", "border-radius:3px")}${o.vnc ? "" : `<div style="position:absolute;left:0;right:0;bottom:0;height:${px(40)};background:#202a32"></div>`}</div>`;
};
/** The session header: ic and icColor of the shield, who, about, buttons (words, or {t, menu}). */
export const sessionHead = (o = {}) => `<div class="shead"><span class="${o.icColor ?? "pos"}">${icon(o.ic ?? "shieldOk")}</span><span class="ui-strong t nw" style="margin-left:10px">${o.who ?? "deploy@web-01"}</span><span class="small m cut grow" data-cut style="margin-left:11px">${o.about ?? "web-01.example.internal · through bastion-01 · host key ED25519 verified"}</span>${(o.buttons ?? ["Files", "Tunnels", "Split", "Search"]).map((x) => `<span class="tb">${x.t ?? x}${x.menu ? icon("down", { size: 12 }) : ""}</span>`).join("")}${o.more === false ? "" : `<span style="margin-left:11px">${iconBtn("more", { cls: "s" })}</span>`}</div>`;
export const vaultState = `<span class="pos" style="margin-right:6px">${icon("unlock", { size: 14 })}</span>Vault unlocked<span style="margin-left:16px">HashiCorp Vault: signed in, 6 h left · Team share: checked 8 s ago · Customer A: offline</span>`;
export const statusBar = (right, left) => `<div class="status">${left ?? vaultState}<span class="grow"></span>${right ?? '3 sessions<span class="m12" style="margin-left:16px">UTF-8 · 132×38</span>'}</div>`;

const strip = (o) => {
  if (o.strip) return o.strip;
  const tabs = (o.tabs ?? defaultTabs).map(tab).join("") + `<span class="ib" style="margin:3px 0 0 0">${icon("plus")}</span>`;
  const quick = `<div class="qc">${icon("search")}<span class="grow">Quick connect or search</span>${key(o.os === "mac" ? "⌘K" : "Ctrl Shift K")}</div>`;
  if (o.os === "mac") {
    const light = (c) => `<span style="width:12px;height:12px;border-radius:50%;background:${c};box-shadow:inset 0 0 0 .5px rgba(0,0,0,.2)"></span>`;
    return `<div class="strip"><div class="row" style="gap:8px;position:absolute;left:16px;top:16px">${light("#ff5f57")}${light("#febc2e")}${light("#28c840")}</div><span style="position:absolute;left:77px;top:7px">${iconBtn("pane")}</span><div class="tabs" style="left:114px">${tabs}</div><div class="row" style="position:absolute;right:8px;top:7px;gap:8px">${quick}${iconBtn("lock")}</div></div>`;
  }
  if (o.os === "windows") {
    const g = (d) => `<span style="width:46px;height:32px;display:flex;align-items:center;justify-content:center;color:var(--text)"><svg width="10" height="10" viewBox="0 0 10 10" fill="none" stroke="currentColor" stroke-width="1"><path d="${d}"/></svg></span>`;
    return `<div class="strip"><span style="position:absolute;left:8px;top:7px">${iconBtn("pane")}</span><div class="tabs">${tabs}</div><div class="row" style="position:absolute;right:150px;top:7px;gap:8px">${quick}${iconBtn("lock")}${iconBtn("menu")}</div><div class="row" style="position:absolute;right:0;top:0">${g("M 0 5.5 H 10")}${g("M 1.5 .5 H 8.5 A 1 1 0 0 1 9.5 1.5 V 8.5 A 1 1 0 0 1 8.5 9.5 H 1.5 A 1 1 0 0 1 .5 8.5 V 1.5 A 1 1 0 0 1 1.5 .5 Z")}${g("M .5 .5 L 9.5 9.5 M 9.5 .5 L .5 9.5")}</div></div>`;
  }
  return `<div class="strip"><span style="position:absolute;left:8px;top:7px">${iconBtn("pane")}</span><div class="tabs">${tabs}</div><div class="row" style="position:absolute;right:6px;top:7px;gap:8px">${quick}${iconBtn("lock")}${iconBtn("menu")}<span style="width:1px;height:20px;background:var(--border);margin:0"></span>${iconBtn("minimize")}${iconBtn("maximize")}${iconBtn("close")}</div></div>`;
};
/** The window. tabs, treeSel, marks, head, session (what is under the header), status, os, over (dialogs; dims the window), float (over the window, no dimming). */
export const window = (o = {}) => {
  const pane = `<div class="cpane"><div class="filter">${icon("filter")}<span data-off>Filter connections</span></div><div class="tree">${tree({ sel: o.treeSel, marks: o.marks, rows: o.tree })}</div><div class="pfoot">${btn("New connection", { kind: "accent", icon: "plus", style: "width:175px" })}${iconBtn("import")}${iconBtn("source")}</div></div>`;
  return `<div class="window" style="${o.style ?? ""}">${strip(o)}<div class="main">${pane}<div class="sess">${o.head ?? sessionHead()}${o.session ?? terminal()}</div></div>${o.status ?? statusBar()}${o.over ? `<div class="veil" style="display:flex;align-items:center;justify-content:center">${o.over}</div>` : ""}${o.float ?? ""}</div>`;
};
export const at = (x, y, inner, more = "") => `<div style="position:absolute;left:${x}px;top:${y}px;${more}">${inner}</div>`;

// ---- Sheets ----------------------------------------------------------------------------------
export const item = (caption, inner, style = "") => `<div class="item" style="${style}"><div class="cap">${caption}</div>${list(inner)}</div>`;
export const sheet = (title, sub, ...rows) => `<div class="sheet" data-lint><div class="title-l">${title}</div><div class="body m" style="margin-top:2px">${sub}</div>${rows.join("")}</div>`;
export const cols = (...c) => `<div class="cols">${c.map((x) => `<div class="c">${list(x)}</div>`).join("")}</div>`;
