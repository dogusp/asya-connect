// A connection or folder that can't be read now, and one that changed meanwhile and so can't be connected to.
import { at, body, btn, btns, defaultTree, sessionCard, sessionHead, small, sp, statusBar, window } from "../kit/kit.mjs";

const words = { Databases: "can't be read", "web-02": "can't connect" };
const tip = (x, y, t) => at(x, y, `<div class="tip shadow" data-lint style="width:330px">${t}</div>`);

export default window({
  tabs: [{ b: "SSH", t: "web-01" }, { b: "SSH", t: "web-02", on: true, mark: "failed" }, { b: "RDP", t: "win-jump" }],
  treeSel: "web-02", tree: defaultTree.map((r) => (words[r.t] ? { ...r, word: words[r.t] } : r.t === "db-primary" ? { ...r, mark: undefined } : r)),
  head: sessionHead({ ic: "shieldAsk", icColor: "m", who: "web-02", about: "not connected", buttons: [] }),
  session: `<div style="flex:1;display:flex;align-items:center;justify-content:center">${sessionCard({ title: "web-02 can't be connected to now", ic: "tri", icColor: "warn" },
    body("It was changed, and can't be read since 14:20: another program holds its file, or you may no longer read it. Asya Connect doesn't use the older version, as the host may be another one now."),
    small("Looked at again every 10 seconds. Last at 14:31.", { style: "margin-top:12px" }),
    btns([btn("Show log"), sp, btn("Close tab"), btn("Connect", { off: true })]))}</div>`,
  status: statusBar("2 sessions"),
  float: tip(150, 352, "Databases can't be read since 14:20. What was read before is used until it can."),
});
