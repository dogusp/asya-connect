// SSH: a way with several hops, what the server said, and the hints of a proxy command.
import { body, btn, btns, cols, field, gap, group, item, note, question, sessionCard, sheet, small, sp, steps } from "../kit/kit.mjs";
import { says } from "../kit/connecting.mjs";

const c = (title, list, acts, o = {}) => sessionCard({ w: 500, title, ...o }, steps(list), btns(acts, { style: "margin-top:8px" }));
const wait = [btn("Show log"), sp, btn("Cancel")];
const proxy = (v, err) => group("Proxy command", field({ mono: true, v, err: true }), "", { err });
const on = (x) => `<div class="onpane" style="width:500px">${x}</div>`;

export default sheet("SSH: the other states", "Of connecting, auth-failed, the questions and the editor's Advanced page.", cols([
  item("Two jump hosts, the second one new: the card waits behind the question", c("Connecting to db-replica", [
    ["ok", "Through bastion-01", "host key matches · signed in as deploy"], ["ok", "Reached bastion-02.example.internal", "from bastion-01 · port 22"], ["now", "Waiting for you: bastion-02's host key is new"], ["next", "Sign in to bastion-02"], ["next", "Go on to db-replica"]], wait)),
  item("A jump host that doesn't let you through", sessionCard({ w: 500, title: "bastion-01 doesn't let you through", ic: "tri", icColor: "neg" }, body("It refused the way to db-replica.example.internal, port 22."), gap(14), steps([["ok", "Reached bastion-01.example.internal", "host key matches · signed in as deploy"], ["bad", "Go on to db-replica", "refused by bastion-01"]]), btns([btn("Show log"), sp, btn("Edit connection"), btn("Try again", { kind: "accent" })], { style: "margin-top:8px" }))),
  item("The server ended the connection while the question was open: it connects once more by itself", c("Connecting to web-01", [["ok", "You trusted its host key"], ["now", "Connecting again", "web-01 had stopped waiting"]], wait)),
], [
  item("What the server said, opened", sessionCard({ w: 500, title: "web-01 refused the sign-in", ic: "tri", icColor: "neg" }, body("It doesn't know this key for the user deploy."), gap(14), says("web-01", "Sign-in for deploy is closed during maintenance,\n2 January, 20:00 to 22:00 UTC."), btns([btn("Show log"), sp, btn("Edit connection"), btn("Try again", { kind: "accent" })], { style: "margin-top:20px" }))),
  item("The same in a question, folded", question({ shadow: false, w: 500, title: "Sign in to web-01", ic: "user" }, group("Password", field({ focus: true, caret: true, eye: true })), gap(14), says("web-01"), btns([sp, btn("Cancel"), btn("Connect", { kind: "accent", key: "Enter" })]))),
  item("Editor, Advanced: a proxy command that can't run, said while it is typed", on([
    proxy("nc %h %p | tee nc.log", "This command needs a shell, and Asya Connect uses none. Put it into a script."),
    gap(16), proxy("C:\\Tools\\way.cmd %h %p", "A batch file can't be a proxy command."),
    gap(16), proxy("nc %h %p %l", "%l isn't known here. There are %h, %p, %r, %n and %%.")].join(""))),
  item("In the Flatpak, under the field", on(note("info", "m", "This package can run only what is inside it. Most such programs aren't."))),
]));
