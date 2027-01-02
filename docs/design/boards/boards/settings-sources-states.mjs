// D1: the states of a source's card that settings.png does not show.
import { btn, cols, field, icon, item, mark, menu, message, progress, ring, sheet, small } from "../kit/kit.mjs";
import { source } from "../kit/settings.mjs";

const pane = (inner) => `<div style="width:782px;background:var(--pane)">${inner}</div>`;
const mine = { ic: "folder", name: "My connections", path: "~/.local/share/asya-connect/connections" };
const tri = `<span class="warn">${icon("tri", { size: 14 })}</span>`;
const problem = (path, why) => `<div style="padding:8px 12px;border-top:1px solid var(--border)"><div class="m12 t">${path}</div>${small(why)}</div>`;

export default sheet("Sources: the other states", "Cards of Settings › Sources. The states that are not here are on settings.png.", cols([
  item("Just added: the name is a field, filled in from the folder and selected", pane(source({ ic: "source", field: `<div style="margin:-4px 0 -1px -11px">${field({ v: "customer-b", selected: true, caret: true, focus: true, w: 260, style: "min-height:28px;padding-top:4px;padding-bottom:4px;font-weight:500;font-size:14px" })}</div>`, path: "/home/me/Projects/customer-b", state: "Folder on this computer · 12 connections" }))),
  item("Reading", pane(source({ ic: "source", name: "Team", path: "/mnt/team/asya-connect", state: `${ring("s14")}Reading… 340 connections so far`, button: "Open folder" }))),
  item("Moving", pane(source({ ...mine, state: `${ring("s14")}Moving to ~/Documents/asya-connect… 31 of 46 files`, more: progress(67, "margin:8px 0 8px") + small("You can open connections, not change them, until it is done."), button: "Cancel" }))),
  item("The move failed", pane(source({ ...mine, state: `${tri}<span class="s">The move failed: the disk is full. Everything is still in the old folder.</span>`, button: "Try again" }))),
  item("Files that could not be read", pane(source({ ic: "source", name: "Team", path: "/mnt/team/asya-connect", about: "NFS share · 41 connections · read and write", state: `${tri}<span class="s">2 files couldn't be read</span><span class="link" style="margin-left:6px">Show</span>`, button: "Open folder" }))),
], [
  item("The source's menu", menu([{ t: "Rename" }, { t: "Open folder" }, { t: "Use for new connections" }, { t: "Check now" }, "-", { t: "Remove from Asya Connect" }])),
  item("The only source: it cannot be removed", menu([{ t: "Rename" }, { t: "Open folder" }, { t: "Use for new connections", on: true }, { t: "Check now" }, "-", { t: "Remove from Asya Connect", h: "Asya Connect needs one source", off: true }], { w: 290 })),
  item("Show: the files that could not be read", `<div class="menu" style="width:380px;padding:0"><div class="row" style="padding:8px 8px 8px 12px"><span class="ui-strong grow">2 files couldn't be read</span><span class="m">${icon("close")}</span></div>${problem("web-07.toml", "Not valid at line 12")}${problem("db.toml", "Written by a newer Asya Connect")}</div>`),
  item("The third reason, for a file with another's id", `<div class="menu" style="width:380px;padding:0"><div style="margin-top:-1px">${problem("web-02 (copy).toml", "Same id as web-02.toml")}</div></div>`),
  item("Refused", message("That folder is inside Team,<br>which is a source already.", [], { style: "box-shadow:none;padding-top:10px;padding-bottom:10px" })),
  item("After Remove", message("Customer A was removed from the list.<br>Its files are untouched.", ["<span>Undo</span>"], { style: "box-shadow:none;padding-top:10px;padding-bottom:10px;gap:16px" })),
]));
