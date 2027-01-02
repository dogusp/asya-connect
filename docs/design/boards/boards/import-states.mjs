// Extra to A1 to A3: the states of an import that the three screens can't show at once.
import { btn, card, cols, field, gap, group, icon, item, message, note, progress, row, sheet, small } from "../kit/kit.mjs";

const w = (inner, n = 586) => `<div class="onpane" style="width:${n}px;padding:15px">${inner}</div>`;
const file = (second, more = "") => card([row([`<span class="s">${icon("file", { size: 20 })}</span>`, `<div class="grow"><div class="body-strong">confCons.xml</div><div class="small m" style="line-height:16px">${second}</div></div>`, btn("Choose another…", { size: "md" })], { gap: 12 }), more], { style: "padding:9px 12px 9px 15px" });
const bad = (s, n, end = "") => note("tri", "neg", s, { end, style: n ? "margin-top:8px" : "" });
const foot = (hint, busy) => `<div class="dialog" style="width:586px"><div style="padding:14px 20px;display:flex;align-items:center;gap:12px"><div class="grow">${hint}</div>${btn("Cancel")}${btn("Import 3,000 connections", { off: true, busy })}</div></div>`;

export default sheet("Importing: the other states", "Of the three import screens. All inside the approved import frame.", cols([
  item("No file yet", w(`<div class="title-s">mRemoteNG</div>${small("Choose confCons.xml, or an export from mRemoteNG 1.75 or later.", { style: "margin:4px 0 12px" })}<div style="height:132px;border:1px solid var(--faint);border-radius:8px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px"><span class="m">${icon("import", { size: 24 })}</span><span class="ui s">Drop the file here</span>${btn("Choose a file…", { size: "md" })}</div>`)),
  item("Reading", w(file("Reading… 1,240 connections so far", progress(41, "margin-top:8px")))),
  item("The wrong file password", w(group("File password", row([field({ hidden: 11, selected: true, err: true, w: 330 }), btn("Open the file", { style: "height:32px" })]), "", { err: "This password doesn't open the file." }))),
  item("Nothing in it", w(note("info", "m", 'No connections in this file. 6 entries were left out. <span class="link">Notes</span>'))),
  item("No ssh_config", w(note("info", "m", "There is no ~/.ssh/config on this computer."))),
  item("Writing, and Cancel removes what was written", foot(`<div class="small s" style="margin-bottom:6px">Writing 1,240 of 3,000…</div>${progress(41)}`, true)),
], [
  item("Can't be read", w([
    "This is not an mRemoteNG connection file. Choose confCons.xml or an XML export.",
    "The file is protected by a Windows account. Export it again from mRemoteNG with a password or without encryption.",
    "The file is larger than 16 MiB.", "The XML can't be read at line 41: the document is not well formed.",
    "The CSV has no “host” column. The first line names the columns."].map((s, n) => bad(s, n)).join("") + bad("Reading the file stopped unexpectedly. Nothing was imported.", 1, btn("Show log", { size: "sm" })))),
  item("Passwords: the vault is locked, or there is none", w(note("lock", "m", "Your vault is locked. Unlock it to keep passwords.", { end: btn("Unlock", { size: "sm" }), center: true }) + gap(8) + note("lock", "m", "You have no vault yet.", { end: btn("Create a vault", { size: "sm" }), center: true }))),
  item("Passwords: a name you have already", w(group("Keep as", row([field({ v: "operator-imported", mono: true, err: true, w: 220 }), btn("Use that one", { style: "height:32px" })]), "", { err: "You have a credential called “operator-imported”." }))),
  item("Passwords and notes: none, or not all", w(["No passwords were found in this file.", "3 more passwords couldn't be opened. Notes says why.", "Everything in the file was taken."].map((s, n) => small(s, { cls: "s", style: n ? "margin-top:8px" : "" })).join(""))),
  item("Into a shared source", w(group("Import into", field({ v: "Team › Imported from mRemoteNG", list: true }), "Everyone who can read the Team share will see these connections."))),
]), cols([
  item("Afterwards", [message("20 connections were imported into Imported from mRemoteNG.", ["<span>Undo</span>", "<span>Show notes</span>"], { style: "box-shadow:none" }), gap(8), message("The import stopped: the disk is full. Nothing was imported.", [], { style: "box-shadow:none" })]),
]));
