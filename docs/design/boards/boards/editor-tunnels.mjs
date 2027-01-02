// editor-tunnels.png with the hints for a remote tunnel and for X11.
import { btn, frame, gap, note, pageList, sep, sw, table, toggle, window } from "../kit/kit.mjs";

const m = (s) => `<span class="m12 t">${s}</span>`;
const line = (kind, from, to, about, starts, on) => [`<span class="ui t">${kind}</span>`, m(from), `<div class="m12 t cut" style="line-height:16px">${to}</div><div class="small m cut" style="line-height:16px">${about}</div>`, `<span class="ui s">${starts}</span>`, sw(on)];

export default window({ over: frame({ title: "Edit connection", crumb: "Team › Production › Web", w: 920, h: 660 }, pageList(200, ["General", "Tunnels", "Terminal", "Files", "Advanced"], 1) + `<div class="page" style="padding:20px 24px">${[
  `<div class="row" style="gap:12px"><div class="grow"><div class="title-s">Tunnels</div><div class="small m" style="margin-top:4px">They use this connection and close with its session.</div></div>${btn("Add local")}${btn("Add remote")}${btn("Add SOCKS proxy")}</div>`,
  gap(14),
  table([{ w: 92, t: "Kind" }, { w: 120, t: "Listens on" }, { t: "Forwards to" }, { w: 112, t: "Starts" }, { w: 42, t: "On" }], [
    line("Local", "127.0.0.1:5432", "db-primary.example.internal:5432", "The database, from here", "With the session", true),
    line("Local", "127.0.0.1:8080", "localhost:80 on web-01", "The site before the load balancer", "By hand", false),
    line("SOCKS proxy", "127.0.0.1:1080", "anywhere web-01 can reach", "Point a browser at it", "By hand", false),
    line("Remote", "web-01:9000", "127.0.0.1:3000 here", "web-01 reaches your dev server", "With the session", true),
  ], { h: 48 }),
  gap(12),
  note("tri", "warn", "A remote tunnel lets web-01 reach a port on this computer. Add one only for a server you trust. Many servers keep it to their own programs, and don't say so."),
  sep(14),
  `<div class="lab" style="margin-bottom:10px">Also forward</div>`,
  toggle(false, "My SSH agent", "Off: web-01 could use your keys while you are connected"), gap(10),
  toggle(false, "X11 windows", "Off: lets programs on web-01 open windows here. Some programs don't run this way."),
].join("")}</div>`, [btn("Test connection"), '<span class="small m grow">Saved as web-01.toml in the Team share.</span>', btn("Cancel"), btn("Save", { kind: "accent", key: "Ctrl S" })]) });
