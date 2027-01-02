// The Files pane of sftp.png: path bar, list, transfers; and the window with the terminal beside it.
import { icon, iconBtn, progress, prompt, small, terminal } from "./kit.mjs";

export const link = (t) => `<span class="link nw">${t}</span>`;
/** ic, t the name, field in its place, size, date, sel, target (its menu is open, or something is dropped on it). */
export const fileRow = (o) => `<div class="fr ${o.sel ? "sel" : ""} ${o.target ? "target" : ""}"><span class="m">${icon(o.ic ?? "file")}</span>${o.field ?? `<span class="cut grow">${o.t}</span>`}${o.word ? `<span class="small warn nw">${o.word}</span>` : ""}<span class="small m sz">${o.size ?? "—"}</span><span class="small m dt">${o.date ?? ""}</span></div>`;
export const shop = [
  { ic: "folder", t: "..", size: " " }, { ic: "folder", t: "releases", date: "Dec 14 18:02" }, { ic: "folder", t: "shared", date: "Nov 02 10:15" },
  { ic: "link", t: "current → releases/2026-12-14", date: "Dec 14 18:02" }, { t: ".env.example", size: "1.2 KB", date: "Oct 21 09:40" },
  { t: "deploy.sh", size: "3.4 KB", date: "Dec 14 17:58" }, { t: "release-2026.12.tar.gz", size: "84 MB", date: "Dec 14 17:40" },
];
/** The rows with changes by name. */
export const shopWith = (by) => shop.map((r) => ({ ...r, ...by[r.t] }));

const pathBar = (parts) => `<div class="row" style="height:50px;flex:none;padding:0 11px 0 14px;gap:6px"><span class="ui s grow cut" data-cut data-long>${parts.map((p, n) => `<span class="m">/</span> <span class="${n === parts.length - 1 ? "ui-strong t" : ""}">${p}</span>`).join(" ")}</span>${iconBtn("up")}${iconBtn("folderPlus")}${iconBtn("refresh")}${iconBtn("close")}</div>`;
const head = `<div class="row small m" style="height:24px;flex:none;padding:0 12px 6px 14px;gap:8px;border-bottom:1px solid var(--border);margin-bottom:4px"><span class="grow">Name</span><span style="width:76px;text-align:right">Size</span><span style="width:88px">Modified</span></div>`;

/** One transfer: t, about at the right, pct, sub under it, ic and icColor before it, end in place of the cross. */
export const transfer = (o) => `<div style="padding:7px 14px 5px"><div class="row" style="gap:8px">${o.ic ? `<span class="${o.icColor}">${icon(o.ic)}</span>` : ""}<span class="ui t cut grow">${o.t}</span>${o.about ? `<span class="small m nw">${o.about}</span>` : ""}${o.end ?? `<span class="m">${icon("close", { size: 14 })}</span>`}</div>${o.pct === undefined ? "" : progress(o.pct, "margin-top:8px")}${o.sub ? `<div class="small ${o.subCls ?? "m"}" style="margin:2px 0 0 ${o.ic ? 24 : 0}px">${o.sub}</div>` : ""}</div>`;
export const transfers = (list) => `<div style="border-top:1px solid var(--border);flex:none;padding:8px 0 10px"><div class="small m" style="padding:0 14px 2px">Transfers</div>${list.map(transfer).join("")}</div>`;
export const running = [{ t: "Uploading release-2026.12.tar.gz", about: "52 of 84 MB · 18.4 MB/s", pct: 62 }, { ic: "check", icColor: "pos", t: "Downloaded access.log to Downloads", end: link("Show") }];

/** path, rows, body in place of the rows, note above them, foot under them, transfers, w, h. */
export const filesPane = (o = {}) => `<div class="files" data-lint style="width:${o.w ?? 460}px;${o.h ? `height:${o.h}px;` : ""}${o.style ?? ""}">${pathBar(o.path ?? ["srv", "www", "shop"])}${head}${o.note ?? ""}<div style="flex:1;min-height:0">${o.body ?? (o.rows ?? shop).map(fileRow).join("")}</div>${o.foot ? `<div class="row small s" style="height:32px;flex:none;padding:0 14px;gap:12px;border-top:1px solid var(--border)">${o.foot}</div>` : ""}${o.transfers ? transfers(o.transfers) : ""}</div>`;
/** What stands in the middle of an empty list. */
export const middle = (ic, color, text, more = "") => `<div style="padding:26px 40px;text-align:center"><div class="${color}" style="display:flex;justify-content:center;margin-bottom:8px">${ic}</div><div class="ui t">${text}</div>${more}</div>`;
export const line = (ic, color, text, end = "") => `<div class="row small s" style="gap:8px;padding:6px 14px 8px;align-items:flex-start"><span class="${color}" style="margin-top:1px">${icon(ic, { size: 14 })}</span><span class="grow">${text}</span>${end}</div>`;

const lines = [
  '<span class="d">Last login: Wed Dec 16 09:12:44 2026 from 192.0.2.15</span>', prompt + "systemctl status nginx --no-pager",
  '<span class="g">●</span> nginx.service - A high performance web server', '     Active: <span class="g">active (running)</span> since Tue 2026-12-15 22:04:11 UTC',
  "   Main PID: 1184 (nginx)", "     Memory: 12.4M (peak: 14.1M)", prompt + "df -h /var", "Filesystem      Size  Used Avail Use% Mounted on", "/dev/vda2        40G   27G   12G  70% /", prompt + '<span class="cur"></span>'];
/** What stands under the session's header: the terminal and the pane. */
export const beside = (pane) => `<div style="flex:1;display:flex;min-height:0"><div style="flex:1;min-width:0;border-right:1px solid var(--border)">${terminal({ lines })}</div>${pane}</div>`;
export const hintRow = (s) => small(s, { style: "padding:0 14px 8px" });
