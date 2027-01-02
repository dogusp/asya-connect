// B1: the question before a shared connection uses this computer.
import { btn, btns, mono, question, sep, sessionCard, sessionHead, small, sp, steps, window } from "../kit/kit.mjs";
import { power, powers, sendsCredential } from "../kit/approval.mjs";

const card = sessionCard({ title: "Connecting to web-02" }, steps([["now", "Waiting for you"], ["next", "Find web-02.example.internal"], ["next", "Check the host key"], ["next", "Sign in"], ["next", "Open the shell"]]), btns([sp, btn("Show log"), btn("Cancel")], { style: "margin-top:6px" }));

export default window({
  tabs: [{ b: "SSH", t: "web-01" }, { b: "SSH", t: "web-02", mark: "ring", on: true }, { b: "RDP", t: "win-jump" }],
  treeSel: "web-02", marks: { "web-02": "ring", "db-primary": null },
  head: sessionHead({ ic: "shieldAsk", icColor: "m", who: "deploy@web-02", about: "web-02.example.internal", buttons: [] }),
  session: `<div style="flex:1;display:flex;align-items:center;justify-content:center">${card}</div>`,
  status: undefined,
  over: question({ w: 560, ic: "shieldAsk", title: "web-02 wants to use your computer" },
    `<div class="body s">These settings come from the Team share, where others can change them. Allow them only if you know why they are there.</div>`,
    powers([
      power("", true, "Runs a command on this computer", "nc -X connect -x proxy.example.internal:3128 %h %p"),
      power("key", false, "Lets web-02 use the keys in your SSH agent while you are connected"),
      power("tunnel", false, `Opens port 5432 on this computer, to ${mono("db-primary.example.internal:5432", "t nw")}`),
    ]),
    sendsCredential("team-deploy", "web-02.example.internal", "port&nbsp;22&nbsp;(SSH)"),
    sep(16),
    small("web-02 can't be reached without these. Asked again when one of these changes."),
    btns([sp, btn("Cancel", { focus: true }), btn("Allow and connect", { kind: "accent" })])),
});
