// I4: adding, replacing and exporting a credential.
import { btn, btns, card, check, cols, field, gap, group, icon, item, message, mono, note, progress, question, row, seg, sheet, small, sp } from "../kit/kit.mjs";

const kinds = ["Password", "SSH key", "Key passphrase", "Token"];
const q = (title, ...x) => question({ shadow: false, w: 560, title }, ...x);
const save = btns([sp, btn("Cancel"), btn("Save", { kind: "accent", key: "Enter" })]);
const withBtn = (f, b) => row([`<div class="grow" style="min-width:0">${f}</div>`, b]);
const wide = { style: "height:32px" };
const notes = group("Notes", field({ ph: "Optional" }), "", { sec: true });
const add = (kind, name, user, parts, o = {}) => q("Add a credential", group("Kind", seg(kinds, kind, { w: 496 })), gap(16), group("Name", field({ v: name, mono: true, err: !!o.taken }), "", { err: o.taken }), gap(16), user === null ? "" : group("User name", field(user ? { v: user } : { ph: "Optional" }), "Used when a connection gives none") + gap(16), parts.join(gap(16)), gap(16), notes, save);
const key = (o = {}) => [
  group("Key", row([btn("Choose a file…", wide), btn("Paste", wide)]) + (o.bad ? "" : `<div class="row" style="gap:8px;margin-top:8px"><span class="pos">${icon("check")}</span><span class="small s nw">ED25519&nbsp; <span class="m12 t">SHA256:7fQx2cV4yLs9hWb0Kp6rTe1aJ3uN8dGiZoXmNq1LmZQ</span></span></div>`), "", { err: o.bad }),
  ...(o.bad ? [] : [group("Passphrase", field({ hidden: 14, eye: true, err: !!o.pass }), "", { err: o.pass })])];
const pick = (on, name, about) => `<div class="row" style="padding:7px 0;gap:12px">${check(on, `<span class="mono">${name}</span>`)}<span class="small m" style="margin-left:auto">${about}</span></div>`;

export default sheet("Adding, replacing and exporting a credential", "Over Settings › Credentials. Deleting acts at once, with Undo.", cols([
  item("A password", add(0, "db-readonly", "readonly", [group("Password", withBtn(field({ v: "vK7mQx2RtLp9WnZc4HsB", mono: true, eye: true }), btn("Make one", wide)), "20 characters. It is shown this once.")])),
  item("The passphrase of a key file", add(2, "laptop-key", null, [group("Key file", withBtn(field({ v: "~/.ssh/id_ed25519", mono: true }), btn("Choose a file…", wide))), group("Passphrase", field({ hidden: 16, eye: true }))])),
  item("In HashiCorp Vault: a path in place of the secret", q("Add a credential", group("Kind", seg(kinds, 0, { w: 496 })), gap(16), group("Name", field({ v: "prod-admin", mono: true })), gap(16), group("Path", withBtn(field({ v: "kv/ops/prod-admin", mono: true }), btn("Choose…", wide)), "Read from HashiCorp Vault at every connection. Nothing of it is kept here."), gap(16), notes, save)),
  item("Show, on a private key: asked once in 5 minutes", q("Enter your vault password to show the key", group("Vault password", field({ caret: true, focus: true, eye: true })), btns([sp, btn("Cancel"), btn("Show", { kind: "accent", key: "Enter" })]))),
  item("After Delete", message("team-deploy deleted. 14 connections now ask when they connect.", ["<span>Undo</span>"], { style: "box-shadow:none" })),
], [
  item("An SSH key", add(1, "team-deploy", "deploy", key())),
  item("A name that is taken, and a token", add(3, "team-deploy", null, [group("Token", field({ hidden: 26, eye: true }))], { taken: "You have a credential called team-deploy." })),
  item("The key is not one, or its passphrase is wrong", card([...key({ bad: "This isn't a private key. Did you choose the .pub file?" }), gap(16), key({ pass: "This passphrase doesn't open the key." })[1]].join(""), { style: "width:560px" })),
  item("Replace key…", q("Replace the key of team-deploy", note("info", "acc", "14 connections use it. Put the new public key on their servers first."), gap(16), key().join(gap(16)), btns([sp, btn("Cancel"), btn("Replace", { kind: "accent" })]))),
  item("Export, encrypted…", q("Export credentials", card([pick(true, "team-deploy", "SSH key"), pick(true, "win-operator", "Password"), pick(false, "kiosk-vnc", "Password")], { style: "padding:5px 15px;margin-bottom:16px" }), `<div class="row" style="gap:12px;align-items:flex-start"><div class="grow">${group("Password for the file", field({ hidden: 18, eye: true }))}</div><div class="grow">${group("Repeat", field({ hidden: 18 }))}</div></div>`, row([`<div style="width:160px">${progress(85)}</div>`, '<span class="small pos">Strong</span>'], { style: "margin:10px 0 16px" }), note("info", "acc", "Whoever has the file and this password has these credentials."), btns([sp, btn("Cancel"), btn("Save the file…", { kind: "accent" })]))),
]));
