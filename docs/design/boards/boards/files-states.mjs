// What hangs on the Files pane: its list's states, renaming, permissions, several rows, transfers, the other questions.
import { body, btn, btns, cb, check, cols, field, gap, group, icon, item, menu, message, mono, question, ring, row, sheet, small, sp } from "../kit/kit.mjs";
import { fileRow, filesPane, line, link, middle, shopWith, transfer } from "../kit/files.mjs";

const pane = (o) => `<div style="border:1px solid var(--border);border-radius:8px;overflow:hidden;width:462px">${filesPane(o)}</div>`;
const few = (by, n = 4) => shopWith(by).slice(1, n + 1);
const q = (o, ...x) => question({ shadow: false, w: 500, ...o }, ...x);
const ask = (title, text, more = "") => q({ title, ic: "trash", icColor: "neg" }, body(text), more, btns([sp, btn("Cancel", { focus: true }), btn("Delete", { kind: "neg" })]));
const done = (t, acts) => message(t, acts, { style: "box-shadow:none" });
const undo = "<span>Undo</span>";
const who = (name, about, r, w, x) => `<div class="row" style="height:44px;border-top:1px solid var(--border)"><div class="grow"><div class="ui t">${name}</div>${small(about, { style: "line-height:15px" })}</div>${[r, w, x].map((on) => `<span style="width:72px;display:flex;justify-content:center">${cb(on)}</span>`).join("")}</div>`;
const rights = (title, words, rows, number, more) => q({ w: 480, title }, `<div class="row small-strong m" style="height:26px"><span class="grow"></span>${words.map((w) => `<span style="width:72px;text-align:center">${w}</span>`).join("")}</div>${rows.join("")}<div style="border-top:1px solid var(--border);padding-top:14px"></div>`,
  row([`<div style="width:96px">${group("As a number", field({ v: number, mono: true }))}</div>`, `<div class="small m grow" style="padding-top:22px">As chmod writes it. The boxes follow.</div>`], { gap: 16 }), more, btns([sp, btn("Cancel"), btn("Change", { kind: "accent", key: "Enter" })]));
const card = (x) => `<div style="border:1px solid var(--border);border-radius:8px;background:var(--pane);width:462px;padding:5px 0">${x}</div>`;

export default sheet("Files: the other states", "Of the pane beside the terminal. The pane itself is on sftp.png and files-menu.png.", cols([
  item("Reading: the list fills as it comes", pane({ path: ["srv", "www", "shop", "releases"], rows: [{ ic: "folder", t: "2026-12-14", date: "Dec 14 18:02" }, { ic: "folder", t: "2026-11-30", date: "Nov 30 11:20" }], foot: `${ring("s14")}<span class="grow">Reading… 1,240 so far</span>${link("Stop")}` })),
  item("Empty", pane({ path: ["srv", "www", "shop", "shared"], body: middle(icon("folder", { size: 24 }), "m", "This folder is empty", small("Drop files here, or press Upload.", { style: "margin-top:2px" })) })),
  item("Hidden files are left out, and counted", pane({ rows: few({}, 2), foot: `<span class="grow">12 hidden</span>${link("Show them")}` })),
  item("You may not look into it", pane({ path: ["root"], body: middle(icon("lock", { size: 24 }), "warn", "You may not look into /root", `<div style="margin-top:12px">${btn("Go back", { size: "md" })}</div>`) })),
  item("It is no longer there", pane({ path: ["srv", "www", "shop", "old"], body: middle(icon("tri", { size: 24 }), "warn", "old is no longer there", `<div style="margin-top:12px">${btn("Go to shop", { size: "md" })}</div>`) })),
  item("Cut at 100,000", pane({ path: ["var", "spool", "jobs"], rows: [{ t: "job-000001", size: "2 KB", date: "Jan 02 04:10" }, { t: "job-000002", size: "2 KB", date: "Jan 02 04:10" }], foot: `<span class="warn">${icon("tri", { size: 14 })}</span><span class="grow">Only the first 100,000 are shown.</span>` })),
  item("The folder to start in isn't there", pane({ path: ["home", "deploy"], note: line("info", "m", "/srv/www/shop isn't there. This is your home folder."), rows: [{ ic: "folder", t: "bin", date: "Aug 11 08:00" }] })),
  item("The connection is lost: the list stays and can't be used", pane({ note: line("tri", "warn", "As it was at 14:20. It is read again when web-01 is back."), rows: few({}, 2) })),
  item("No files on this server", pane({ body: middle(icon("tri", { size: 24 }), "warn", "web-01 has no file service", small("Its SSH server doesn't offer SFTP. The terminal goes on.", { style: "margin-top:2px" })) })),
], [
  item("Renaming, in the row", pane({ rows: few({ shared: { sel: true, field: `<div class="grow">${field({ v: "shared", selected: true, caret: true, focus: true, style: "min-height:26px;padding:3px 7px;background:var(--pane)" })}</div>` } }, 3) })),
  item("The name is taken: the field stays open", pane({ rows: few({ shared: { sel: true, field: `<div class="grow">${field({ v: "releases", caret: true, err: true, style: "min-height:26px;padding:3px 7px;background:var(--pane)" })}</div>` } }, 2), foot: `<span class="neg">${icon("tri", { size: 14 })}</span><span class="neg">releases is already there.</span>` })),
  item("After renaming, and after a change of permissions", [done("shared is now called common.", [undo]), gap(8), done("deploy.sh: 755, was 644.", [undo])]),
  item("Several rows, and their menu", [pane({ rows: few({ ".env.example": { sel: true }, shared: { sel: true }, releases: { sel: true } }, 5), foot: "3 chosen" }), gap(8), menu([{ t: "Download 3 items", k: "Ctrl Enter" }, { t: "Download to…" }, "-", { t: "Rename", h: "Choose one", off: true }, { t: "Permissions…", h: "Choose one", off: true }, { t: "Copy paths", k: "Ctrl C" }, "-", { t: "New folder", k: "Ctrl Shift N" }, "-", { t: "Delete…", k: "Delete", neg: true }])]),
  item("Beside the rows, or an empty list", menu([{ t: "Upload…", k: "Ctrl U" }, { t: "New folder", k: "Ctrl Shift N" }, "-", { t: "Show hidden files", k: "Ctrl H", on: true }, { t: "Read again", k: "F5" }])),
  item("Dropping on a folder", pane({ rows: few({ releases: { target: true } }, 2), foot: "Upload 2 files into releases" })),
  item("A link that leads nowhere, and a name with signs that can't be shown", card(fileRow({ ic: "link", t: "latest → releases/old", word: "leads nowhere", date: "Nov 02 10:15" }) + fileRow({ t: `report${'<span class="odd">U+202E</span>'}fdp.exe`, size: "1.1 MB", date: "Jan 02 09:48" }))),
]), cols([
  item("Permissions of a file", rights("Permissions of deploy.sh", ["Read", "Change", "Run"], [who("Its owner", "User 1000", true, true, true), who("Its group", "Group 33", true, false, true), who("Everyone else", "On web-01", true, false, true)], "755", "")),
  item("Of a folder, with more than the nine", rights("Permissions of shared", ["List", "Change", "Enter"], [who("Its owner", "User 1000", true, true, true), who("Its group", "Group 33", true, true, true), who("Everyone else", "On web-01", false, false, false)], "2770", `<div class="row small s" style="gap:8px;margin-top:12px"><span class="m">${icon("info", { size: 14 })}</span>New files in it get its group. That stays as it is.</div>`)),
  item("Refused by the server", done("You may not change deploy.sh. It belongs to another user.", [])),
  item("Downloading a folder asks first. On Windows without the check box", q({ title: "Download releases?", ic: "folder" }, body("214 files, 1.2 GB, into Downloads."), check(false, "Keep permissions", "Files you can run there can be run here, by you alone.", { style: "margin-top:16px" }), btns([sp, btn("Cancel"), btn("Download", { kind: "accent", key: "Enter", focus: true })]))),
], [
  item("Deleting one file", ask("Delete deploy.sh from web-01?", "It can't be brought back.")),
  item("A link", ask("Delete the link current from web-01?", "Only the link goes. What it leads to stays.")),
  item("Several, one of them too large to count in two seconds", ask("Delete 3 items from web-01?", "releases, shared and .env.example, with more than 12,400 files in them. They can't be brought back.")),
  item("Not all of it could be deleted", done("211 of 214 files were deleted. You may not delete the others.", ["<span>Show</span>"])),
]), cols([
  item("Transfers, one under the other: two run, the rest wait", card([
    transfer({ t: "Uploading release-2026.12.tar.gz", about: "52 of 84 MB · 18.4 MB/s", pct: 62 }),
    transfer({ t: "Downloading releases", about: "96 of 214 files", pct: 41 }),
    transfer({ t: "Upload logs.tar.gz", about: "Waiting" }),
    transfer({ t: "Deleting old", about: "120 of 380 files", pct: 32 }),
    transfer({ t: "Downloading report.pdf", about: "Waits for your answer", end: link("Answer") }),
  ].join(""))),
  item("While the connection is lost", card(transfer({ t: "Uploading release-2026.12.tar.gz", about: "52 of 84 MB", pct: 62, sub: "Goes on by itself when web-01 is back." }))),
], [
  item("How they end", card([
    transfer({ ic: "check", icColor: "pos", t: "Downloaded access.log to Downloads", end: link("Show") }),
    transfer({ ic: "check", icColor: "pos", t: "Downloaded con.txt to Downloads", sub: "Saved as _con.txt: this computer can't use that name.", end: link("Show") }),
    transfer({ ic: "check", icColor: "pos", t: "Downloaded deploy.sh to Downloads", sub: "Not executable.", end: link("Show") }),
    transfer({ ic: "tri", icColor: "warn", t: "Uploaded site.conf", sub: "Only deploy can read it: web-01 didn't let its permissions be set." }),
    transfer({ ic: "check", icColor: "pos", t: "Downloaded shop to Downloads", sub: "3 links were left out.", end: link("Show") }),
    transfer({ ic: "tri", icColor: "warn", t: "Downloaded releases: 211 of 214 files", sub: `3 failed. ${link("Which ones")}`, end: link("Try again") }),
    transfer({ ic: "tri", icColor: "neg", t: "logs.tar.gz wasn't uploaded", sub: "web-01 has no space left.", end: link("Try again") }),
    transfer({ ic: "tri", icColor: "neg", t: "fifo.pipe wasn't downloaded", sub: "It isn't a file, so there is nothing to copy." }),
    transfer({ ic: "info", icColor: "m", t: "Downloading release.tar.gz", about: "3 of 84 MB", pct: 4, sub: "It changed meanwhile, so it was started again." }),
  ].join(""))),
  item("A file was to be replaced, on a server that can't do it in one step", card([
    transfer({ ic: "tri", icColor: "neg", t: "site.conf wasn't replaced", sub: `The new one isn't there, and the old one is now called ${mono(".site.conf.1.old", "s")}.`, end: link("Give it its name back") }),
    transfer({ ic: "check", icColor: "pos", t: "Uploaded site.conf", sub: `The old one couldn't be deleted. It is still there as ${mono(".site.conf.1.old", "s")}.`, end: link("Delete it") }),
  ].join(""))),
  item("After Give it its name back, and when that fails too", [done("site.conf is the old one again.", []), gap(8), done("You may not rename it. Ask whoever runs web-01.", [])]),
  item("Too much is open at once: eight folders are being read already", pane({ path: ["srv", "www", "shop", "shared"], body: middle(icon("tri", { size: 24 }), "warn", "Too many folders are being read at once", `<div style="margin-top:12px">${btn("Try again", { size: "md" })}</div>`) })),
]));
