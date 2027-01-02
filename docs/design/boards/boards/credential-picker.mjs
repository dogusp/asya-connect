// C2: choosing what a connection signs in with.
import { btn, btns, cols, field, gap, group, icon, iconBtn, item, mono, note, question, ring, row, scrollbar, sheet, small, sp } from "../kit/kit.mjs";

const head = (s) => `<div class="small-strong m" style="padding:8px 10px 4px">${s}</div>`;
const line = (name, about, o = {}) => `<div class="mi ${o.sel ? "sel" : ""} ${o.off ? "off" : ""}" style="height:44px"${o.off ? " data-off" : ""}><div class="grow"><div class="m13">${name}</div><div class="small ${o.off ? "" : "m"}" style="line-height:15px">${about}</div></div>${o.sel ? `<span class="acc">${icon("check")}</span>` : ""}${o.end ?? ""}</div>`;
const act = (s, ic, sel) => `<div class="mi ${sel ? "sel" : ""}" style="font-size:13px"><span class="m">${icon(ic)}</span>${s}</div>`;
const actions = (neu = "New credential…") => `<div class="ms"></div>${act("Ask every time", "user")}${act(neu, "plus")}${act("Choose in HashiCorp Vault…", "key")}`;
const list = (rows, o = {}) => `<div style="width:323px">${group("Sign in with", field({ v: o.now ?? "team-deploy · My vault", list: true }))}<div class="menu" style="width:323px;margin-top:4px;position:relative"><div style="padding:4px 4px 2px">${field({ ph: o.typed ? "" : "Find a credential", v: o.typed, focus: true, caret: true, icon: "search" })}</div>${rows}</div></div>`;
const hv = head("HashiCorp Vault") + line("prod-admin", "Password · kv/ops/prod-admin");
const missing = head("Not set up here") + line("db-readonly", "Used in Team", { end: btn("Set it up", { size: "sm" }) });

const bar = (path) => `<div class="row" style="height:36px;gap:6px;border-bottom:1px solid var(--border);padding:0 10px" >${path}</div>`;
const crumbs = `<span class="ui m">kv</span><span class="m">/</span><span class="ui-strong t">ops</span><span class="m">/</span><span class="grow"></span>${iconBtn("refresh")}`;
const entry = (ic, name, sel, end = "") => `<div class="row" style="height:30px;gap:8px;padding:0 10px;${sel ? "background:var(--sel);box-shadow:inset 3px 0 0 var(--accent)" : ""}"><span class="${sel ? "s" : "m"}">${icon(ic)}</span><span class="ui t grow">${name}</span>${end}</div>`;
const chevron = `<span class="m">${icon("chevron", { size: 14 })}</span>`;
const browser = question({ shadow: false, w: 620, title: "Choose in HashiCorp Vault", style: "height:520px;padding:23px 27px" },
  `<div class="row" style="gap:16px;align-items:stretch;height:296px"><div class="table grow" style="background:var(--win)">${bar(crumbs)}<div style="padding:8px 8px 6px">${field({ ph: "Filter", icon: "filter" })}</div>${entry("folder", "..")}${entry("folder", "databases", false, chevron)}${entry("folder", "network", false, chevron)}${entry("lock", "backup")}${entry("lock", "prod-admin", true)}${entry("lock", "staging-admin")}</div>
  <div style="width:240px"><div class="ui-strong mono t" style="margin-bottom:12px">prod-admin</div>${group("Password from", field({ v: "password", list: true, mono: true }))}${gap(16)}${group("User name from", field({ v: "username", list: true, mono: true }))}${small("Version 7, saved 12 December", { style: "margin-top:12px" })}</div></div>`,
  gap(16), group("Name for it", field({ v: "prod-admin", mono: true, w: 308 }), "Connections use this name. It is yours and doesn't change Vault."),
  btns([sp, btn("Cancel"), btn("Use this", { kind: "accent", key: "Enter" })], { style: "margin-top:10px" }));
const small2 = (inner, path = crumbs) => `<div class="table" style="background:var(--win);width:323px">${bar(path)}<div style="height:84px;display:flex;align-items:center;justify-content:center;padding:0 16px;text-align:center">${inner}</div></div>`;

export default sheet("Choosing a credential", "The list opens from a “Sign in with” field and is as wide as the field; the browser opens from its last entry.", cols([
  item("The list", list(head("My vault") + line("team-deploy", "SSH key · ED25519", { sel: true }) + line("win-operator", "Password · operator") + hv + missing + actions())),
], [
  item("The vault is locked", list(head("My vault") + `<div class="row" style="padding:4px 8px 6px 10px;gap:8px"><span class="m">${icon("lock")}</span><span class="ui s grow">Your vault is locked</span>${btn("Unlock", { size: "sm" })}</div>` + hv + actions())),
  item("Nothing matches", list(`<div class="ui s" style="padding:10px 10px 6px">No credential matches “pro-x”</div>` + actions("New credential “pro-x”…"), { typed: "pro-x" })),
], [
  item("For RDP: a kind it cannot use", list(head("My vault") + line("win-operator", "Password · operator", { sel: true }) + line("team-deploy", "RDP needs a password", { off: true }) + actions(), { now: "win-operator · My vault" })),
  item("No credentials at all", list(`<div class="ui s" style="padding:10px 10px 6px">No credentials yet</div>` + actions(), { now: "Ask every time" })),
]), cols([item("The browser of HashiCorp Vault", browser)], [
  item("The browser's list: reading", small2(row([ring("s14"), '<span class="ui s">Reading kv/ops…</span>'], { gap: 10 }))),
  item("May not list: the path is typed", small2('<span class="ui s">You may not list this folder. If you know the path, type it.</span>', `<div class="grow">${field({ v: "kv/ops/", mono: true, caret: true, focus: true, style: "min-height:28px;padding-top:4px;padding-bottom:4px" })}</div>`)),
  item("Empty folder", small2('<span class="ui m">Nothing here.</span>')),
], [
  item("Deleted secret, in place of its fields", `<div class="onpane" style="width:220px;padding:15px"><div class="ui-strong mono t" style="margin-bottom:8px">prod-admin</div><div class="ui s">The newest version was deleted.</div></div>`),
  item("Signed out", `<div class="card" style="width:220px"><div class="row" style="gap:8px"><span class="m">${icon("lock")}</span><span class="body-strong">Not signed in</span></div><div class="small m" style="margin:4px 0 12px">Connections that use it ask you to sign in.</div>${btn("Sign in", { kind: "accent" })}</div>`),
]));
