// A3: what did not come along.
import { btn, field, gap, icon, importFrame, row, seg, window } from "../kit/kit.mjs";

const line = ([name, why, end, many]) => `<div class="row" style="height:29px;gap:8px;border-top:1px solid var(--border);padding:0 12px 0 ${many ? 8 : 12}px">${many ? `<span class="m">${icon("chevron", { size: 14 })}</span>` : ""}<span class="ui t cut" style="width:${many ? 118 : 136}px;flex:none">${name}</span><span class="small m grow">${why}</span>${end ? `<span class="ui link">${end}</span>` : ""}</div>`;
const part = (title, count, rows) => `<div style="margin-bottom:12px"><div class="small-strong s" style="margin-bottom:6px">${title} <span class="m">(${count})</span></div><div class="table"><div style="margin-top:-1px">${rows.map(line).join("")}</div></div></div>`;

export default window({ over: importFrame(3, [
  seg([["Connections", 20], ["Passwords", 4], ["Notes", 11]], 2, { w: 420 }), gap(12),
  row([field({ ph: "Filter notes", icon: "filter", w: 300 }), '<span class="grow"></span>', btn("Copy all")]), gap(12),
  part("Left out", 4, [["old-switch", "Telnet isn't supported."], ["db-legacy", "It goes through “jump-old”, which isn't in the file. A jump host is never skipped."], ["printer", "It has no host."], ["web-01", "You have it already, in Team › Production › Web.", "Show"]]),
  part("Changed", 3, [["web (2)", "Called “web” in the file. The folder has one already."], ["win-files", "Shared its drives. Asya Connect shares one folder, which you choose when connecting."], ["build-01", "Runs a proxy command. It is switched off until you allow it in the connection."]]),
  part("Not carried", 4, [["win-jump", "Password: encrypted for one Windows account, which only that account can open."], ["win-jump", "“alternate shell”: commands are never imported."], ["12 connections", "“compression”: Asya Connect has no such setting.", "", true], ["Whole file", "Column “Cost centre” isn't read."]]),
], ["Nothing is written until you press Import.", "Import 20 connections"]) });
