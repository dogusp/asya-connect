// A2: the passwords found in the file.
import { cb, field, gap, importFrame, note, seg, small, table, window } from "../kit/kit.mjs";

const line = (on, name, what, whose, used) => [cb(on), field({ mono: true, v: on ? name : "", ph: name, off: !on, w: 220, style: "min-height:30px;padding-top:5px;padding-bottom:5px" }), `<div class="ui ${on ? "t" : "s"}">${what}</div><div class="small m" style="line-height:15px">${whose}</div>`, `<span class="ui s">${used}</span>`];

export default window({ over: importFrame(3, [
  seg([["Connections", 20], ["Passwords", 4], ["Notes", 11]], 1, { w: 420 }), gap(14),
  note("lock", "acc", "Passwords never go into a connection file. The ones you keep go into your vault, and the connections refer to them by name."), gap(14),
  table([{ w: 32, t: cb(true) }, { w: 220, t: "Keep as" }, { t: "For" }, { w: 170, t: "Used by" }], [
    line(true, "operator-imported", "Password", "operator", "6 connections"),
    line(true, "gateway-imported", "Password", "EXAMPLE\\gw", "4 connections, gateway"),
    line(true, "id_ed25519", "Passphrase", "of ~/.ssh/id_ed25519", "2 connections"),
    line(false, "kiosk-lobby", "Password", "no user name", "1 connection"),
  ], { h: 44 }),
  small("One you don't keep is forgotten, and its connections ask when they connect.", { style: "margin:8px 0 16px" }),
  note("tri", "warn", "This file holds passwords anyone can read. Delete it when the import is done."),
], ["3 of 4 passwords will be kept.", "Import 20 connections"]) });
