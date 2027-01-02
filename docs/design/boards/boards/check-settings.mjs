// The approved settings.png, drawn with the kit: compare it with docs/design/screens/settings.png.
import { btn, card, field, group, icon, iconBtn, mark, row, settings, settingsPages, small, tag, window } from "../kit/kit.mjs";

const source = (ic, name, label, path, about, state, word, button) => card(row([
  `<span class="tile" style="align-self:flex-start">${icon(ic)}</span>`,
  `<div style="width:562px"><div class="row" style="gap:8px"><span class="body-strong">${name}</span>${label ? tag(label) : ""}</div><div class="m12 s" style="margin-top:3px">${path}</div>${small(about, { style: "margin-top:2px" })}<div class="row small m" style="gap:6px;margin-top:3px">${mark(state)}${word}</div></div>`,
  `<div class="grow"></div><div class="row" style="align-self:flex-start;gap:5px;margin-right:-1px">${btn(button, { size: "md" })}${iconBtn("more", { cls: "s" })}</div>`,
], { gap: 14 }), { style: "padding:14px 16px 14px" });

export default window({ over: settings("Sources", [
  `<div class="row" style="align-items:flex-start"><div style="width:600px"><div class="title-l">Sources</div><div class="ui m" style="line-height:20px;margin:5px 0 12px">A source is a folder of connection files. Add a folder on a share (NFS, SMB or a synced folder) to share connections with your team. Passwords never go into a source.</div></div><span class="grow"></span>${btn("Add a folder…", { kind: "accent" })}</div>`,
  `<div class="col" style="gap:12px">`,
  source("folder", "My connections", "Default", "~/.local/share/asya-connect/connections", "Local folder · 6 connections · changes seen at once", "on", "Up to date", "Move…"),
  source("source", "Team", "", "/mnt/team/asya-connect", "NFS share · 41 connections · read and write · checked every 10 seconds, because NFS does not report changes", "on", "Checked 8 seconds ago", "Open folder"),
  source("source", "Customer A", "Read-only", "/mnt/customer-a/connections", "SMB share · 12 connections · you can open them but not change them", "warn", "Offline since 09:58 · showing the last read", "Try again"),
  `</div><div style="height:12px"></div>`,
  group("New connections go to", field({ v: "My connections", list: true, w: 300 })),
  small("If a source can't be reached, its connections stay in the list from the last read, marked offline, and can still be opened. Edits to them wait until it is back.", { style: "margin-top:12px" }),
], { pages: settingsPages.filter((p) => p !== "Sessions") }) });
