// Extra to B1: the other forms of the question, and the sentence of every power.
import { btn, btns, cols, field, gap, item, mono, question, row, scrollbar, seg, sep, sheet, small, sp } from "../kit/kit.mjs";
import { power, powers } from "../kit/approval.mjs";

const q = (title, ...x) => question({ shadow: false, w: 560, ic: "shieldAsk", title }, ...x);
const P = (s) => `<div class="body s">${s}</div>`;
const team = P("These settings come from the Team share, where others can change them. Allow them only if you know why they are there.");
const again = small("Asked again when one of these changes.");
const allow = (o = {}) => btn("Allow and connect", { kind: o.off ? "" : "accent", ...o });
const cancel = btn("Cancel", { focus: true });
const all = [
  power("link", false, "Goes through your connection bastion-01"), power("", true, "Runs a command on this computer", "nc -X connect -x proxy.example.internal:3128 %h %p"), power("file", false, "Reads a key file on this computer", "~/.ssh/id_ed25519"),
  power("key", false, "Lets web-02 use the keys in your SSH agent while you are connected"), power("monitor", false, "Lets programs on web-02 open windows here, and see what you type into them"),
  power("tunnel", false, `Opens port 5432 on this computer, to ${mono("db-primary.example.internal:5432", "t nw")}`), power("", true, "Opens port 1080 to <b class=\"ui-strong\">everyone on your network</b>, to anywhere web-02 can reach"), power("", true, `Lets web-02 reach ${mono("127.0.0.1:3000")} on this computer`),
  power("shieldOk", false, `Takes the saved host key of ${mono("bastion")} as proof for ${mono("web-02.example.internal")}`), power("file", false, `Reads ${mono("~/team_known_hosts")} to check the server`), power("shieldOpen", false, "Accepts older host key types", "ssh-rsa"),
  power("printer", false, "Shares your printers"), power("key", false, "Lets win-jump use your smart card"), power("mic", false, "Lets win-jump hear your microphone"), power("clip", false, "Shares your clipboard with kiosk-lobby, both ways"),
];
const folder = (chosen) => q("win-jump wants to use your computer", team, powers([power("folder", false, "Shares a folder with win-jump", chosen ? "~/Shared/win-jump" : "", { more: chosen ? `<div class="row" style="gap:8px;margin-top:8px">${seg(["Read and change", "Only read"], 1)}${btn("Choose another…", { size: "md" })}</div>` : `<div style="margin-top:8px">${btn("Choose…", { size: "md" })}</div>` })]), chosen ? again : small("Choose the folder to share, or connect without it."), btns([btn("Connect without them", { kind: "plain flush" }), sp, cancel, allow({ off: !chosen })]));

export default sheet("The question before a connection uses this computer: its other forms", "The screen is approval.png. Rows that reach into this computer carry the triangle and come first.", cols([
  item("It works without them, too", q("web-02 wants to use your computer", team, powers([power("key", false, "Lets web-02 use the keys in your SSH agent while you are connected"), power("tunnel", false, `Opens port 5432 on this computer, to ${mono("db-primary.example.internal:5432", "t nw")}`)]), again, btns([btn("Connect without them", { kind: "plain flush" }), sp, cancel, allow()]))),
  item("Changed since it was allowed", q("What web-02 does on your computer has changed", team, powers([power("", true, `Lets web-02 reach ${mono("127.0.0.1:3000")} on this computer`, "", { badge: "New" }), power("tunnel", false, `Opens port 5433 on this computer, to ${mono("db-primary.example.internal:5432", "t nw")}`, "", { badge: "Changed", was: "port 5432" })]), again, btns([btn("Connect without them", { kind: "plain flush" }), sp, cancel, allow()]))),
  item("Only a credential", q("Send team-deploy to web-02?", P("You haven't used this credential with web-02.example.internal, port 22. Whoever runs that server will receive it."), btns([sp, cancel, btn("Send and connect", { kind: "accent" })]))),
  item("Only a credential, when it is a key", q("Send team-deploy to web-02?", P("You haven't used this credential with web-02.example.internal, port 22. Whoever runs that server will see its public key and can't copy the private one."), btns([sp, cancel, btn("Send and connect", { kind: "accent" })]))),
  item("From quick connect, with your own ssh_config", q("db wants to use your computer", P("Your ~/.ssh/config runs a command for db."), powers([power("", true, "Runs a command on this computer", "ssh -W %h:%p bastion.example.internal")]), again, btns([sp, cancel, allow()]))),
], [
  item("A folder to share: not chosen", folder(false)),
  item("A folder to share: chosen", folder(true)),
  item("Many: allowed only after its end was seen", q("web-02 wants to use your computer", team, `<div class="card" data-scroll style="position:relative;height:372px;overflow:hidden;margin:16px 0;padding:0 16px">${[...all.slice(0, 11)].sort((a, b) => b.includes('class="warn"') - a.includes('class="warn"')).join('<div class="sepl"></div>')}${scrollbar(4, 190)}</div>`, small("Scroll down to see all 14."), btns([sp, cancel, allow({ off: true })]))),
  item("From an import, in My connections", q("build-01 wants to use your computer", P("This command came with an import from ~/.ssh/config."), powers([power("", true, "Runs a command on this computer", "nc -X connect -x proxy.example.internal:3128 %h %p")]), again, btns([sp, cancel, allow()]))),
]), cols([item("The sentence of every power, each with its exact value where there is one", `<div class="card" style="width:1206px;padding:4px 16px;columns:2;column-gap:40px">${all.map((x) => `<div style="break-inside:avoid;border-bottom:1px solid var(--border)">${x}</div>`).join("")}</div>`)]));
