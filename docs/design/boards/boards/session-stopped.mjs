// I3: a session its isolation stopped, one that ended, one that can't start, and what blocks a connection.
import { btn, btns, card, cols, icon, item, mono, question, row, sessionCard, sessionHead, sheet, sp } from "../kit/kit.mjs";

const P = (s) => `<div class="body s">${s}</div>`;
const c = (o, text, acts) => sessionCard({ w: 500, ic: "tri", ...o }, P(text), btns(acts));
export default sheet("When a session stops, or can't start", "In the place of the session. The main button is last.", cols([
  item("Its isolation stopped it: it does not reconnect by itself", c({ title: "Asya Connect stopped web-01", icColor: "neg" }, "Its process tried something a session may never do. The server may have been trying to break in, or there is a mistake in Asya Connect. Your other sessions are not affected.", [btn("Show log"), btn("Report a problem"), sp, btn("Close tab", { kind: "accent", focus: true })])),
  item("Its process ended", c({ title: "web-01 ended unexpectedly", icColor: "neg" }, "Its process stopped. Your other sessions go on.", [btn("Show log"), btn("Edit connection"), sp, btn("Reconnect", { kind: "accent", key: "Enter" })])),
  item("No session can be locked in on this computer", c({ title: "Sessions can't start on this computer", icColor: "neg" }, "Asya Connect can't lock a session in here, so it doesn't open one.", [btn("Show log"), sp, btn("Why, and what to do", { kind: "accent" })])),
], [
  item("The jump host is gone", c({ title: "web-02's jump host is missing", icColor: "warn" }, "bastion-02 is in no source now.", [btn("Show log"), btn("Edit connection"), sp, btn("Choose another", { kind: "accent" })])),
  item("Another way to sign in is needed", c({ title: "web-01 asks for another sign-in", icColor: "warn" }, "It takes a key or a certificate, no password.", [btn("Show log"), sp, btn("Edit connection", { kind: "accent" })])),
  item("A certificate with limits, once per set of limits", question({ shadow: false, w: 500, title: "The certificate comes with limits", ic: "info" }, P("Vault signed it, and the server will apply these:"), card([`<div class="ui t">Runs only ${mono("backup.sh")}</div>`, `<div class="ui t" style="margin-top:6px">Only from ${mono("192.0.2.0/24")}</div>`], { style: "margin-top:12px;padding:11px 15px" }), btns([sp, btn("Cancel"), btn("Connect", { kind: "accent", key: "Enter" })]))),
]), cols([
  item("Weaker isolation, allowed in the settings: the shield and its tooltip", `<div style="border:1px solid var(--border);border-bottom:0;width:1206px">${sessionHead({ ic: "shieldOpen", icColor: "warn", about: 'web-01.example.internal · through bastion-01 · host key ED25519 verified <span class="warn">· partly isolated</span>' })}</div><div class="small t" style="display:inline-block;margin:6px 0 0 12px;padding:6px 10px;border-radius:6px;background:var(--raised);border:1px solid var(--bstrong)">You allowed weaker isolation in Settings › Security.</div>`),
]));
